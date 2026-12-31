pub mod container;
pub mod cpu;
pub mod disk;
pub mod kernel;
pub mod memory;
pub mod network;
pub mod process;

use serde::{Deserialize, Serialize};

/// Combined host & kernel telemetry snapshot (RED / USE / Golden Signals foundation).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostMetricsSnapshot {
    pub cpu: cpu::CpuMetrics,
    pub memory: memory::MemoryMetrics,
    pub network: network::NetworkMetrics,
    pub disk: disk::DiskMetrics,
    pub kernel: kernel::KernelMetrics,
}
