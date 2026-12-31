//! Reconciler for `network.kwall.io` CRDs (`KwallNetworkPolicy`, `KwallIPSet`, `KwallDDoSProtection`).

use kwall_crds::PolicyStatus;
use kwall_operator_core::ready_status;

pub fn reconcile_network_policy(generation: u64, total_nodes: u32) -> PolicyStatus {
    ready_status(generation, total_nodes)
}
