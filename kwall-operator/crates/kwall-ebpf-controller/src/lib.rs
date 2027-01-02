//! Reconciler managing eBPF program lifecycle and node rollout state.

use kwall_crds::{Condition, ConditionType, KwallAgentSpec, NodeRolloutStatus, PolicyStatus};
use kwall_operator_core::{degraded_status, ready_status, ReconcileAction, Reconciler};

/// Stateless idempotent controller for node eBPF hook attachment rollout.
#[derive(Debug, Default, Clone, Copy)]
pub struct EbpfController;

impl Reconciler<KwallAgentSpec> for EbpfController {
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
                        reason: "EbpfDisabled".to_owned(),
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
        let any_hook = spec.xdp || spec.tc || spec.kprobes || spec.tracepoints || spec.cgroup;
        if !any_hook {
            return (
                degraded_status(generation, total_nodes, 0, "NoEbpfHooksEnabled"),
                ReconcileAction::RequeueAfterSecs(60),
            );
        }
        (
            reconcile_ebpf_programs(generation, total_nodes),
            ReconcileAction::RequeueAfterSecs(300),
        )
    }
}

pub fn reconcile_ebpf_programs(generation: u64, total_nodes: u32) -> PolicyStatus {
    ready_status(generation, total_nodes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn degrades_when_no_hooks_enabled() {
        let ctrl = EbpfController;
        let spec = KwallAgentSpec {
            enabled: true,
            xdp: false,
            tc: false,
            kprobes: false,
            tracepoints: false,
            cgroup: false,
        };
        let (status, action) = ctrl.reconcile(&spec, 1, 2);
        assert_eq!(status.phase, "Degraded");
        assert_eq!(action, ReconcileAction::RequeueAfterSecs(60));
    }
}
