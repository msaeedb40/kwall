//! Reconciler for `detection.kwall.io` CRDs (`KwallDetectionRule`, `KwallBehaviorPolicy`).

use kwall_crds::PolicyStatus;
use kwall_operator_core::ready_status;

pub fn reconcile_detection_rules(generation: u64, total_nodes: u32) -> PolicyStatus {
    ready_status(generation, total_nodes)
}
