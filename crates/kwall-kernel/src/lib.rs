//! Kernel behavior and integrity monitoring primitives.

use kwall_core::EventSeverity;
use serde::{Deserialize, Serialize};

/// Kernel-level event captured via tracepoints, kprobes, fentry/fexit, or LSM hooks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KernelEvent {
    pub hook_name: String,
    pub pid: u32,
    pub latency_ns: u64,
    pub return_code: i64,
}

/// Evaluates basic kernel anomaly thresholds (e.g., suspicious module load or excessive latency).
pub fn classify_kernel_event(event: &KernelEvent, latency_warn_ns: u64) -> EventSeverity {
    if event.hook_name.contains("module_load") || event.hook_name.contains("bpf_prog_load") {
        return EventSeverity::High;
    }
    if event.latency_ns >= latency_warn_ns {
        return EventSeverity::Medium;
    }
    EventSeverity::Info
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_module_load_as_high() {
        let ev = KernelEvent {
            hook_name: "sys_module_load".to_owned(),
            pid: 42,
            latency_ns: 100,
            return_code: 0,
        };
        assert_eq!(classify_kernel_event(&ev, 10_000), EventSeverity::High);
    }
}
