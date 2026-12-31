//! Reconciler for `observability.kwall.io` CRDs (`KwallObservability`, collectors, profiling).

use kwall_crds::PolicyStatus;
use kwall_operator_core::ready_status;

pub fn reconcile_observability(generation: u64, total_nodes: u32) -> PolicyStatus {
    ready_status(generation, total_nodes)
}
