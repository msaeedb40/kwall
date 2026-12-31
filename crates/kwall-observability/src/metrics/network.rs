use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkMetrics {
    pub rx_packets: u64,
    pub tx_packets: u64,
    pub drops: u64,
    pub tcp_retransmissions: u64,
}
