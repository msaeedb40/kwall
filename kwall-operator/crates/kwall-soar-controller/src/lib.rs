//! Reconciler for `response.kwall.io` CRDs (`KwallPlaybook`, `KwallResponsePolicy`).

use kwall_crds::PolicyStatus;
use kwall_operator_core::ready_status;

pub fn reconcile_soar_policy(generation: u64, total_nodes: u32) -> PolicyStatus {
    ready_status(generation, total_nodes)
}
