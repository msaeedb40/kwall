//! Idempotent reconciler for `KwallSecurityPolicy`.

use kwall_crds::{
    Condition, ConditionType, KwallSecurityPolicySpec, NodeRolloutStatus, PolicyStatus,
};
use kwall_operator_core::{failed_status, ready_status, ReconcileAction, Reconciler};

/// Stateless idempotent controller for `KwallSecurityPolicy`.
#[derive(Debug, Default, Clone, Copy)]
pub struct SecurityPolicyController;

impl Reconciler<KwallSecurityPolicySpec> for SecurityPolicyController {
    fn reconcile(
        &self,
        spec: &KwallSecurityPolicySpec,
        generation: u64,
        total_nodes: u32,
    ) -> (PolicyStatus, ReconcileAction) {
        if let Err(reason) = spec.validate() {
            return (
                failed_status(generation, total_nodes, reason),
                ReconcileAction::RequeueAfterSecs(30),
            );
        }
        let status = reconcile_security_policy(spec, generation, total_nodes);
        (status, ReconcileAction::RequeueAfterSecs(300))
    }
}

/// Reconcile a `KwallSecurityPolicy` spec into its observed status.
pub fn reconcile_security_policy(
    spec: &KwallSecurityPolicySpec,
    generation: u64,
    total_nodes: u32,
) -> PolicyStatus {
    if let Err(reason) = spec.validate() {
        return failed_status(generation, total_nodes, reason);
    }
    if !spec.enabled {
        return PolicyStatus {
            phase: "Disabled".to_owned(),
            observed_generation: generation,
            conditions: vec![Condition {
                condition_type: ConditionType::Accepted,
                status: true,
                reason: "PolicyDisabled".to_owned(),
            }],
            nodes: NodeRolloutStatus {
                total: total_nodes,
                ready: 0,
                failed: 0,
            },
        };
    }
    ready_status(generation, total_nodes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reconciles_enabled_policy_to_ready() {
        let spec = KwallSecurityPolicySpec {
            enabled: true,
            enforcement_mode: "audit".to_owned(),
            ebpf_enabled: true,
            automatic_blocking: false,
        };
        let status = reconcile_security_policy(&spec, 3, 5);
        assert_eq!(status.phase, "Ready");
        assert_eq!(status.observed_generation, 3);
        assert_eq!(status.nodes.ready, 5);
    }

    #[test]
    fn rejects_invalid_enforcement_mode() {
        let controller = SecurityPolicyController;
        let spec = KwallSecurityPolicySpec {
            enabled: true,
            enforcement_mode: "yolo".to_owned(),
            ebpf_enabled: true,
            automatic_blocking: false,
        };
        let (status, action) = controller.reconcile(&spec, 2, 4);
        assert_eq!(status.phase, "Failed");
        assert_eq!(action, ReconcileAction::RequeueAfterSecs(30));
    }
}
