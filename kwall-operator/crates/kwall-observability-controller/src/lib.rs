//! Reconciler for `observability.kwall.io` CRDs (`KwallObservability`, collectors, profiling).

use kwall_crds::{KwallObservabilitySpec, PolicyStatus};
use kwall_operator_core::{failed_status, ready_status, ReconcileAction, Reconciler};

/// Stateless idempotent controller for `KwallObservability`.
#[derive(Debug, Default, Clone, Copy)]
pub struct ObservabilityController;

impl Reconciler<KwallObservabilitySpec> for ObservabilityController {
    fn reconcile(
        &self,
        spec: &KwallObservabilitySpec,
        generation: u64,
        total_nodes: u32,
    ) -> (PolicyStatus, ReconcileAction) {
        if spec.sample_every_n == 0 {
            return (
                failed_status(generation, total_nodes, "SampleEveryNMustBePositive"),
                ReconcileAction::RequeueAfterSecs(30),
            );
        }
        (
            reconcile_observability(generation, total_nodes),
            ReconcileAction::RequeueAfterSecs(300),
        )
    }
}

pub fn reconcile_observability(generation: u64, total_nodes: u32) -> PolicyStatus {
    ready_status(generation, total_nodes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_zero_sampling_rate() {
        let ctrl = ObservabilityController;
        let spec = KwallObservabilitySpec {
            metrics_enabled: true,
            tracing_enabled: true,
            profiling_enabled: false,
            sample_every_n: 0,
        };
        let (status, action) = ctrl.reconcile(&spec, 1, 3);
        assert_eq!(status.phase, "Failed");
        assert_eq!(action, ReconcileAction::RequeueAfterSecs(30));
    }
}
