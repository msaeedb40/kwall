//! Reconciler for `xdr.kwall.io` CRDs (`KwallXDRPolicy`).

use kwall_crds::{Condition, ConditionType, KwallXdrPolicySpec, NodeRolloutStatus, PolicyStatus};
use kwall_operator_core::{failed_status, ready_status, ReconcileAction, Reconciler};

/// Stateless idempotent controller for `KwallXDRPolicy`.
#[derive(Debug, Default, Clone, Copy)]
pub struct XdrPolicyController;

impl Reconciler<KwallXdrPolicySpec> for XdrPolicyController {
    fn reconcile(
        &self,
        spec: &KwallXdrPolicySpec,
        generation: u64,
        total_nodes: u32,
    ) -> (PolicyStatus, ReconcileAction) {
        if spec.correlation_window_secs == 0 {
            return (
                failed_status(generation, total_nodes, "CorrelationWindowMustBePositive"),
                ReconcileAction::RequeueAfterSecs(30),
            );
        }
        if !spec.enabled {
            return (
                PolicyStatus {
                    phase: "Disabled".to_owned(),
                    observed_generation: generation,
                    conditions: vec![Condition {
                        condition_type: ConditionType::Accepted,
                        status: true,
                        reason: "XdrDisabled".to_owned(),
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
            reconcile_xdr_policy(generation, total_nodes),
            ReconcileAction::RequeueAfterSecs(300),
        )
    }
}

pub fn reconcile_xdr_policy(generation: u64, total_nodes: u32) -> PolicyStatus {
    ready_status(generation, total_nodes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_zero_correlation_window() {
        let ctrl = XdrPolicyController;
        let spec = KwallXdrPolicySpec {
            enabled: true,
            correlation_window_secs: 0,
        };
        let (status, _) = ctrl.reconcile(&spec, 1, 2);
        assert_eq!(status.phase, "Failed");
    }
}
