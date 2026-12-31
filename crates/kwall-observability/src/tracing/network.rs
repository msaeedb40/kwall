use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkTrace {
    pub flow_id: String,
    pub dns_latency_us: u64,
    pub tcp_handshake_us: u64,
}
