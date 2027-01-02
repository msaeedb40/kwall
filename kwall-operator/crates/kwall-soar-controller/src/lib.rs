//! Reconciler for `response.kwall.io` CRDs (`KwallPlaybook`, `KwallResponsePolicy`).

use kwall_crds::{Condition, ConditionType, KwallPlaybookSpec, NodeRolloutStatus, PolicyStatus};
use kwall_operator_core::{ready_status, ReconcileAction, Reconciler};

/// Stateless idempotent controller for `KwallPlaybook`.
#[derive(Debug, Default, Clone, Copy)]
pub struct SoarPlaybookController;

impl Reconciler<KwallPlaybookSpec> for SoarPlaybookController {
    fn reconcile(
        &self,
        spec: &KwallPlaybookSpec,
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
                        reason: "PlaybookDisabled".to_owned(),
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
            reconcile_soar_policy(generation, total_nodes),
            ReconcileAction::RequeueAfterSecs(300),
        )
    }
}

pub fn reconcile_soar_policy(generation: u64, total_nodes: u32) -> PolicyStatus {
    ready_status(generation, total_nodes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reconciles_dry_run_playbook_to_ready() {
        let ctrl = SoarPlaybookController;
        let spec = KwallPlaybookSpec {
            enabled: true,
            dry_run: true,
            max_retries: 3,
        };
        let (status, action) = ctrl.reconcile(&spec, 1, 2);
        assert_eq!(status.phase, "Ready");
        assert_eq!(action, ReconcileAction::RequeueAfterSecs(300));
    }
}
