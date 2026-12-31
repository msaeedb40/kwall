use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct KernelMetrics {
    pub event_rate_per_sec: u64,
    pub ebpf_prog_runs: u64,
}
