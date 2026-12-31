//! Idempotent reconciler for `KwallSecurityPolicy`.

use kwall_crds::{
    Condition, ConditionType, KwallSecurityPolicySpec, NodeRolloutStatus, PolicyStatus,
};
use kwall_operator_core::ready_status;

/// Reconcile a `KwallSecurityPolicy` spec into its observed status.
pub fn reconcile_security_policy(
    spec: &KwallSecurityPolicySpec,
    generation: u64,
    total_nodes: u32,
) -> PolicyStatus {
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
}
