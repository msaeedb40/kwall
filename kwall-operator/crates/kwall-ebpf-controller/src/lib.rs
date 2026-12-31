//! Reconciler managing eBPF program lifecycle and node rollout state.

use kwall_crds::PolicyStatus;
use kwall_operator_core::ready_status;

pub fn reconcile_ebpf_programs(generation: u64, total_nodes: u32) -> PolicyStatus {
    ready_status(generation, total_nodes)
}
