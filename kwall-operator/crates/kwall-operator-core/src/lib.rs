//! Shared reconciliation utilities: finalizers, exponential backoff, and status helpers.

use kwall_crds::{Condition, ConditionType, NodeRolloutStatus, PolicyStatus};

/// Finalizer attached to kWALL CRDs so controllers clean up eBPF/control-plane state safely.
pub const KWALL_FINALIZER: &str = "kwall.io/finalizer";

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
                condition_type: ConditionType::ProgramLoaded,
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backoff_clamps_to_max() {
        assert_eq!(backoff_secs(0, 60), 1);
        assert_eq!(backoff_secs(3, 60), 8);
        assert_eq!(backoff_secs(20, 60), 60);
    }
}
