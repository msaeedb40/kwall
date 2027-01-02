//! Shared reconciliation utilities: finalizers, exponential backoff, requeue actions,
//! and condition status helpers for all kWALL domain controllers.

use kwall_crds::{Condition, ConditionType, NodeRolloutStatus, PolicyStatus};

/// Finalizer attached to kWALL CRDs so controllers clean up eBPF/control-plane state safely.
pub const KWALL_FINALIZER: &str = "kwall.io/finalizer";

/// Reconciliation action returned by domain controllers (mirrors `kube_runtime::controller::Action`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReconcileAction {
    /// Re-run reconciliation after a steady-state interval (seconds).
    RequeueAfterSecs(u64),
    /// Wait for the next watch event without scheduling a timer.
    AwaitChange,
}

/// Lifecycle state for finalizer-protected deletion cleanup.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FinalizerPhase {
    /// Attach [`KWALL_FINALIZER`] before applying desired state.
    Attach,
    /// Finalizer is present and resource is active.
    Active,
    /// Resource is terminating; clean up external/eBPF state then remove finalizer.
    Cleanup,
    /// Cleanup done; safe for Kubernetes to delete the object.
    Deleted,
}

/// Determine the next finalizer step from object metadata flags.
pub const fn next_finalizer_phase(has_finalizer: bool, is_deleting: bool) -> FinalizerPhase {
    match (has_finalizer, is_deleting) {
        (false, false) => FinalizerPhase::Attach,
        (true, false) => FinalizerPhase::Active,
        (true, true) => FinalizerPhase::Cleanup,
        (false, true) => FinalizerPhase::Deleted,
    }
}

/// Generic idempotent reconciler contract implemented by domain controllers.
pub trait Reconciler<Spec> {
    fn reconcile(
        &self,
        spec: &Spec,
        generation: u64,
        total_nodes: u32,
    ) -> (PolicyStatus, ReconcileAction);
}

/// Compute bounded exponential backoff delay in seconds (`2^attempt`, capped at `max_secs`).
pub fn backoff_secs(attempt: u32, max_secs: u64) -> u64 {
    let shift = attempt.min(16);
    let raw = 1u64.checked_shl(shift).unwrap_or(max_secs);
    raw.min(max_secs)
}

/// Construct a `Ready` status snapshot for an enforced policy.
pub fn ready_status(observed_generation: u64, total_nodes: u32) -> PolicyStatus {
    PolicyStatus {
        phase: "Ready".to_owned(),
        observed_generation,
        conditions: vec![
            Condition {
                condition_type: ConditionType::Accepted,
                status: true,
                reason: "PolicyValidated".to_owned(),
            },
            Condition {
                condition_type: ConditionType::Ready,
                status: true,
                reason: "Reconciled".to_owned(),
            },
            Condition {
                condition_type: ConditionType::ProgramLoaded,
                status: true,
                reason: "EBPFProgramAttached".to_owned(),
            },
            Condition {
                condition_type: ConditionType::ProgramAttached,
                status: true,
                reason: "EBPFProgramAttached".to_owned(),
            },
            Condition {
                condition_type: ConditionType::Enforced,
                status: true,
                reason: "PolicyApplied".to_owned(),
            },
        ],
        nodes: NodeRolloutStatus {
            total: total_nodes,
            ready: total_nodes,
            failed: 0,
        },
    }
}

/// Construct a `Failed` status snapshot when server-side validation or apply fails.
pub fn failed_status(observed_generation: u64, total_nodes: u32, reason: &str) -> PolicyStatus {
    PolicyStatus {
        phase: "Failed".to_owned(),
        observed_generation,
        conditions: vec![
            Condition {
                condition_type: ConditionType::Accepted,
                status: false,
                reason: reason.to_owned(),
            },
            Condition {
                condition_type: ConditionType::Failed,
                status: true,
                reason: reason.to_owned(),
            },
        ],
        nodes: NodeRolloutStatus {
            total: total_nodes,
            ready: 0,
            failed: total_nodes,
        },
    }
}

/// Construct a `Degraded` status snapshot for partial node rollout failures.
pub fn degraded_status(
    observed_generation: u64,
    total_nodes: u32,
    ready_nodes: u32,
    reason: &str,
) -> PolicyStatus {
    let failed = total_nodes.saturating_sub(ready_nodes);
    PolicyStatus {
        phase: "Degraded".to_owned(),
        observed_generation,
        conditions: vec![
            Condition {
                condition_type: ConditionType::Accepted,
                status: true,
                reason: "PolicyValidated".to_owned(),
            },
            Condition {
                condition_type: ConditionType::Degraded,
                status: true,
                reason: reason.to_owned(),
            },
        ],
        nodes: NodeRolloutStatus {
            total: total_nodes,
            ready: ready_nodes,
            failed,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backoff_clamps_to_max() {
        assert_eq!(backoff_secs(0, 60), 1);
        assert_eq!(backoff_secs(3, 60), 8);
        assert_eq!(backoff_secs(20, 60), 60);
    }

    #[test]
    fn finalizer_transitions_cover_lifecycle() {
        assert_eq!(next_finalizer_phase(false, false), FinalizerPhase::Attach);
        assert_eq!(next_finalizer_phase(true, false), FinalizerPhase::Active);
        assert_eq!(next_finalizer_phase(true, true), FinalizerPhase::Cleanup);
        assert_eq!(next_finalizer_phase(false, true), FinalizerPhase::Deleted);
    }

    #[test]
    fn degraded_and_failed_statuses_report_node_counts() {
        let degraded = degraded_status(2, 5, 3, "NodeTimeout");
        assert_eq!(degraded.phase, "Degraded");
        assert_eq!(degraded.nodes.failed, 2);

        let failed = failed_status(4, 3, "ValidationError");
        assert_eq!(failed.phase, "Failed");
        assert_eq!(failed.nodes.failed, 3);
    }
}
