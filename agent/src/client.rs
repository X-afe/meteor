// SPDX-License-Identifier: MPL-2.0

use std::fs;
use std::time::Duration;

use tokio::sync::{mpsc, watch};
use tokio_stream::wrappers::ReceiverStream;
use tonic::transport::{Certificate, Channel, ClientTlsConfig, Identity};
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

    let tls = ClientTlsConfig::new()
        .domain_name(cfg.server_name.clone())
        .ca_certificate(Certificate::from_pem(ca_pem))
        .identity(Identity::from_pem(cert_pem, key_pem));

    let channel = Channel::from_shared(cfg.endpoint.clone())?
        .tls_config(tls)?
        .connect_timeout(Duration::from_secs(10))
        .connect()
        .await?;

    Ok(channel)
}
