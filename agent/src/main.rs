// SPDX-License-Identifier: MPL-2.0

mod art;
mod client;
mod config;
mod executor;
mod host;
mod proto;
mod scheduler;

use clap::Parser;
use tokio::sync::watch;
use tracing::info;
use tracing_subscriber::EnvFilter;

use crate::config::AgentConfig;

const AGENT_VERSION: &str = env!("CARGO_PKG_VERSION");

fn startup_banner() -> String {
    format!("meteor-bot v{AGENT_VERSION} (gRPC + mTLS attack agent)")
}

#[tokio::main]
async fn main() {
    let _ = rustls::crypto::ring::default_provider().install_default();

    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .with_target(false)
        .init();

    let cfg = AgentConfig::parse();
    info!("{}", startup_banner());

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    tokio::spawn(async move {
        if tokio::signal::ctrl_c().await.is_ok() {
            let _ = shutdown_tx.send(true);
        }
    });

    client::run_client(cfg, shutdown_rx).await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn banner_includes_version() {
        let banner = startup_banner();
        assert!(banner.contains("meteor-bot"));
        assert!(banner.contains(AGENT_VERSION));
    }
}
