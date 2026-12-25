// SPDX-License-Identifier: MPL-2.0

use std::fs;
use std::sync::Arc;
use std::time::Duration;

use hyper_util::rt::TokioIo;
use rustls::RootCertStore;
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, watch};
use tokio_rustls::TlsConnector;
use tokio_stream::wrappers::ReceiverStream;
use tonic::transport::{Channel, Endpoint, Uri};
use tower::service_fn;
use tracing::{error, info, warn};

use crate::config::AgentConfig;
use crate::host::collect_register_request;
use crate::proto::c2v1::agent_service_client::AgentServiceClient;
use crate::proto::c2v1::{AgentEvent, CoreCommand};
use crate::scheduler::Scheduler;

const INITIAL_BACKOFF_MS: u64 = 500;
const MAX_BACKOFF_MS: u64 = 15_000;

/// Connects over TLS 1.3 mTLS, registers the agent, and runs the bidirectional
/// `ControlStream` loop with exponential backoff on transient failures.
pub async fn run_client(cfg: AgentConfig, mut shutdown: watch::Receiver<bool>) {
    let agent_id = cfg
        .agent_id
        .clone()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(crate::host::detect_hostname);

    let mut backoff_ms = INITIAL_BACKOFF_MS;

    loop {
        if *shutdown.borrow() {
            break;
        }

        match connect_and_stream(&cfg, &agent_id, shutdown.clone()).await {
            Ok(()) => {
                info!(agent_id = %agent_id, "C2 stream closed cleanly");
                if *shutdown.borrow() {
                    break;
                }
                backoff_ms = INITIAL_BACKOFF_MS;
            }
            Err(err) => {
                error!(agent_id = %agent_id, error = %err, backoff_ms, "C2 session error; retrying");
            }
        }

        tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    break;
                }
            }
            _ = tokio::time::sleep(Duration::from_millis(backoff_ms)) => {}
        }

        backoff_ms = (backoff_ms * 2).min(MAX_BACKOFF_MS);
    }
}

async fn connect_and_stream(
    cfg: &AgentConfig,
    agent_id: &str,
    shutdown: watch::Receiver<bool>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let channel = build_mtls_channel(cfg).await?;
    let mut client = AgentServiceClient::new(channel);

    let reg_req = collect_register_request(agent_id);
    let resp = client.register(reg_req).await?.into_inner();
    if !resp.accepted {
        return Err(format!("registration rejected: {}", resp.reason).into());
    }
    info!(agent_id = %agent_id, endpoint = %cfg.endpoint, "registered with meteor orchestrator");

    let (event_tx, event_rx) = mpsc::channel::<AgentEvent>(128);
    let (cmd_tx, cmd_rx) = mpsc::channel::<CoreCommand>(64);

    let scheduler = Scheduler::new(agent_id.to_string(), cfg.max_workers, event_tx);
    let hb_interval = Duration::from_secs(cfg.heartbeat_sec.max(1));
    let sched_shutdown = shutdown.clone();
    let sched_handle = tokio::spawn(async move {
        scheduler.run(cmd_rx, hb_interval, sched_shutdown).await;
    });

    let outbound = ReceiverStream::new(event_rx);
    let mut inbound = match client.control_stream(outbound).await {
        Ok(resp) => resp.into_inner(),
        Err(err) => {
            drop(cmd_tx);
            let _ = sched_handle.await;
            return Err(err.into());
        }
    };

    let mut rx_shutdown = shutdown;
    loop {
        tokio::select! {
            _ = rx_shutdown.changed() => {
                if *rx_shutdown.borrow() {
                    break;
                }
            }
            msg = inbound.message() => {
                match msg {
                    Ok(Some(cmd)) => {
                        if cmd_tx.send(cmd).await.is_err() {
                            break;
                        }
                    }
                    Ok(None) => {
                        warn!(agent_id = %agent_id, "orchestrator closed ControlStream");
                        break;
                    }
                    Err(status) => {
                        drop(cmd_tx);
                        let _ = sched_handle.await;
                        return Err(format!("ControlStream RPC error: {status}").into());
                    }
                }
            }
        }
    }

    drop(cmd_tx);
    let _ = sched_handle.await;
    Ok(())
}

async fn build_mtls_channel(
    cfg: &AgentConfig,
) -> Result<Channel, Box<dyn std::error::Error + Send + Sync>> {
    let ca_pem = fs::read(&cfg.ca_cert)?;
    let cert_pem = fs::read(&cfg.client_cert)?;
    let key_pem = fs::read(&cfg.client_key)?;

    let mut roots = RootCertStore::empty();
    for ca in CertificateDer::pem_slice_iter(&ca_pem) {
        roots.add(ca?)?;
    }
    if roots.is_empty() {
        return Err("no CA certificates found in ca_cert PEM".into());
    }

    let client_certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(&cert_pem)
        .collect::<Result<Vec<_>, _>>()?
        .into_iter()
        .collect();
    if client_certs.is_empty() {
        return Err("no client certificates found in client_cert PEM".into());
    }
    let client_key = PrivateKeyDer::from_pem_slice(&key_pem)?;

    let provider = Arc::new(crypto_provider());
    let mut tls_cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_root_certificates(roots)
        .with_client_auth_cert(client_certs, client_key)?;
    tls_cfg.alpn_protocols = vec![b"h2".to_vec()];

    let connector = TlsConnector::from(Arc::new(tls_cfg));
    let server_name = ServerName::try_from(cfg.server_name.clone())?.to_owned();

    let endpoint =
        Endpoint::from_shared(cfg.endpoint.clone())?.connect_timeout(Duration::from_secs(10));

    let channel = endpoint
        .connect_with_connector(service_fn(move |uri: Uri| {
            let connector = connector.clone();
            let server_name = server_name.clone();
            async move {
                let (host, port) = resolve_connect_target(&uri)?;
                let tcp = TcpStream::connect((host.as_str(), port)).await?;
                let tls = connector.connect(server_name, tcp).await?;
                Ok::<_, Box<dyn std::error::Error + Send + Sync>>(TokioIo::new(tls))
            }
        }))
        .await?;

    Ok(channel)
}

/// Returns the `ring` provider used for all agent TLS.
///
/// rustls 0.23.48 deprecated it because `ring` has no post-quantum key exchange.
/// It is kept deliberately: `aws-lc-rs` would bring a heavier native build to the
/// musl and MinGW cross-compiled agents.
#[allow(deprecated)]
pub fn crypto_provider() -> rustls::crypto::CryptoProvider {
    rustls::crypto::ring::default_provider()
}

fn resolve_connect_target(uri: &Uri) -> Result<(String, u16), std::io::Error> {
    let raw_host = uri
        .host()
        .ok_or_else(|| std::io::Error::other("missing host in C2 endpoint URI"))?;
    let host = raw_host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(raw_host);
    if host.is_empty() {
        return Err(std::io::Error::other("empty host in C2 endpoint URI"));
    }
    let port = uri.port_u16().unwrap_or(443);
    Ok((host.to_string(), port))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[test]
    fn resolve_connect_target_strips_ipv6_brackets_and_preserves_hosts() {
        let ipv4: Uri = "https://127.0.0.1:50051".parse().expect("valid ipv4 uri");
        assert_eq!(
            resolve_connect_target(&ipv4).expect("ipv4 target"),
            ("127.0.0.1".to_string(), 50051)
        );

        let hostname: Uri = "https://meteor-core".parse().expect("valid hostname uri");
        assert_eq!(
            resolve_connect_target(&hostname).expect("hostname target"),
            ("meteor-core".to_string(), 443)
        );

        let ipv6_loopback: Uri = "https://[::1]:50051".parse().expect("valid ipv6 uri");
        assert_eq!(
            resolve_connect_target(&ipv6_loopback).expect("ipv6 target"),
            ("::1".to_string(), 50051)
        );

        let ipv6_addr: Uri = "https://[2001:db8::1]:8443"
            .parse()
            .expect("valid ipv6 uri");
        assert_eq!(
            resolve_connect_target(&ipv6_addr).expect("ipv6 target"),
            ("2001:db8::1".to_string(), 8443)
        );
    }

    #[tokio::test]
    async fn resolve_connect_target_connects_to_ipv6_loopback_socket() {
        let Ok(listener) = TcpListener::bind("[::1]:0").await else {
            return;
        };
        let port = listener.local_addr().expect("local addr").port();
        let uri: Uri = format!("https://[::1]:{port}")
            .parse()
            .expect("valid ipv6 uri");
        let (host, resolved_port) = resolve_connect_target(&uri).expect("ipv6 target");
        let accept_task = tokio::spawn(async move { listener.accept().await });
        let client_res = TcpStream::connect((host.as_str(), resolved_port)).await;
        assert!(
            client_res.is_ok(),
            "TcpStream::connect failed for {host}:{resolved_port}: {:?}",
            client_res.err()
        );
        let _ = accept_task.await;
    }
}
