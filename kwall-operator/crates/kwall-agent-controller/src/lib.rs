//! Reconciler for `system.kwall.io` CRDs (`KwallAgent`, `KwallConfig`, `KwallUpgrade`).

use kwall_crds::{Condition, ConditionType, KwallAgentSpec, NodeRolloutStatus, PolicyStatus};
use kwall_operator_core::{ready_status, ReconcileAction, Reconciler};

/// Stateless idempotent controller for `KwallAgent`.
#[derive(Debug, Default, Clone, Copy)]
pub struct AgentController;

impl Reconciler<KwallAgentSpec> for AgentController {
    fn reconcile(
        &self,
        spec: &KwallAgentSpec,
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
                        reason: "AgentDisabled".to_owned(),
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
            reconcile_agent(generation, total_nodes),
            ReconcileAction::RequeueAfterSecs(300),
        )
    }
}

pub fn reconcile_agent(generation: u64, total_nodes: u32) -> PolicyStatus {
    ready_status(generation, total_nodes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reconciles_enabled_and_disabled_agent() {
        let ctrl = AgentController;
        let enabled = KwallAgentSpec {
            enabled: true,
            xdp: true,
            tc: true,
            kprobes: true,
            tracepoints: true,
            cgroup: true,
        };
        let (status, _) = ctrl.reconcile(&enabled, 1, 4);
        assert_eq!(status.phase, "Ready");
        assert_eq!(status.nodes.ready, 4);

        let disabled = KwallAgentSpec {
            enabled: false,
            ..enabled
        };
        let (status, action) = ctrl.reconcile(&disabled, 2, 4);
        assert_eq!(status.phase, "Disabled");
        assert_eq!(action, ReconcileAction::AwaitChange);
    }
}
