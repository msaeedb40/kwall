//! Reconciler for `detection.kwall.io` CRDs (`KwallDetectionRule`, `KwallBehaviorPolicy`).

use kwall_crds::{
    Condition, ConditionType, KwallDetectionRuleSpec, NodeRolloutStatus, PolicyStatus,
};
use kwall_operator_core::{failed_status, ready_status, ReconcileAction, Reconciler};

/// Stateless idempotent controller for `KwallDetectionRule`.
#[derive(Debug, Default, Clone, Copy)]
pub struct DetectionRuleController;

impl Reconciler<KwallDetectionRuleSpec> for DetectionRuleController {
    fn reconcile(
        &self,
        spec: &KwallDetectionRuleSpec,
        generation: u64,
        total_nodes: u32,
    ) -> (PolicyStatus, ReconcileAction) {
        if spec.rule_id.trim().is_empty() {
            return (
                failed_status(generation, total_nodes, "RuleIdRequired"),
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
                        reason: "RuleDisabled".to_owned(),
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
            reconcile_detection_rules(generation, total_nodes),
            ReconcileAction::RequeueAfterSecs(300),
        )
    }
}

pub fn reconcile_detection_rules(generation: u64, total_nodes: u32) -> PolicyStatus {
    ready_status(generation, total_nodes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_empty_rule_id() {
        let ctrl = DetectionRuleController;
        let spec = KwallDetectionRuleSpec {
            enabled: true,
            rule_id: "   ".to_owned(),
            severity: "high".to_owned(),
        };
        let (status, _) = ctrl.reconcile(&spec, 1, 2);
        assert_eq!(status.phase, "Failed");
    }
}
