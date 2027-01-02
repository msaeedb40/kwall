//! Reconciler for `network.kwall.io` CRDs (`KwallNetworkPolicy`, `KwallIPSet`, `KwallDDoSProtection`).

use kwall_crds::{
    Condition, ConditionType, KwallNetworkPolicySpec, NodeRolloutStatus, PolicyStatus,
};
use kwall_operator_core::{ready_status, ReconcileAction, Reconciler};

/// Stateless idempotent controller for `KwallNetworkPolicy`.
#[derive(Debug, Default, Clone, Copy)]
pub struct NetworkPolicyController;

impl Reconciler<KwallNetworkPolicySpec> for NetworkPolicyController {
    fn reconcile(
        &self,
        spec: &KwallNetworkPolicySpec,
        generation: u64,
        total_nodes: u32,
    ) -> (PolicyStatus, ReconcileAction) {
        if !spec.enabled {
            return (
                PolicyStatus {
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
                },
                ReconcileAction::AwaitChange,
            );
        }
        (
            reconcile_network_policy(generation, total_nodes),
            ReconcileAction::RequeueAfterSecs(300),
        )
    }
}

pub fn reconcile_network_policy(generation: u64, total_nodes: u32) -> PolicyStatus {
    ready_status(generation, total_nodes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reconciles_enabled_and_disabled_network_policy() {
        let ctrl = NetworkPolicyController;
        let enabled = KwallNetworkPolicySpec {
            enabled: true,
            ingress: true,
            egress: true,
            default_deny: false,
        };
        let (status, action) = ctrl.reconcile(&enabled, 1, 3);
        assert_eq!(status.phase, "Ready");
        assert_eq!(action, ReconcileAction::RequeueAfterSecs(300));

        let disabled = KwallNetworkPolicySpec {
            enabled: false,
            ..enabled
        };
        let (status, action) = ctrl.reconcile(&disabled, 2, 3);
        assert_eq!(status.phase, "Disabled");
        assert_eq!(action, ReconcileAction::AwaitChange);
    }
}
