//! Reconciler for `system.kwall.io` CRDs (`KwallAgent`, `KwallConfig`, `KwallUpgrade`).

use kwall_crds::PolicyStatus;
use kwall_operator_core::ready_status;

pub fn reconcile_agent(generation: u64, total_nodes: u32) -> PolicyStatus {
    ready_status(generation, total_nodes)
}
