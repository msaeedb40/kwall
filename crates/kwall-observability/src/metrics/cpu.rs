use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CpuMetrics {
    pub utilization_pct: u8,
    pub system_pct: u8,
}
