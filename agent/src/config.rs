// SPDX-License-Identifier: MPL-2.0

use std::path::PathBuf;

use clap::Parser;

#[derive(Debug, Clone, Parser)]
#[command(
    name = "meteor-bot",
    version,
    about = "METEOR gRPC + mTLS cyber range attack execution agent"
)]
pub struct AgentConfig {
    /// Orchestrator gRPC C2 endpoint (e.g. https://10.0.0.1:50051)
    #[arg(long, env = "METEOR_C2_ENDPOINT")]
    pub endpoint: String,

    /// Expected TLS server DNS/SAN name on the orchestrator certificate
    #[arg(long, env = "METEOR_SERVER_NAME", default_value = "meteor-core")]
    pub server_name: String,

    /// Path to PEM-encoded range Root CA certificate
    #[arg(long, env = "METEOR_CA_CERT")]
    pub ca_cert: PathBuf,

    /// Path to PEM-encoded node client certificate
    #[arg(long, env = "METEOR_CLIENT_CERT")]
    pub client_cert: PathBuf,

    /// Path to PEM-encoded node client private key
    #[arg(long, env = "METEOR_CLIENT_KEY")]
    pub client_key: PathBuf,

    /// Unique node/agent identifier (defaults to system hostname)
    #[arg(long, env = "METEOR_AGENT_ID")]
    pub agent_id: Option<String>,

    /// Heartbeat interval in seconds
    #[arg(long, env = "METEOR_HEARTBEAT_SEC", default_value_t = 5)]
    pub heartbeat_sec: u64,

    /// Maximum concurrent attack task workers
    #[arg(long, env = "METEOR_MAX_WORKERS", default_value_t = 4)]
    pub max_workers: usize,
}
