//! Unified runtime security coordinator combining process, filesystem, and identity checks.

use kwall_core::{EnforcementAction, ProcessContext};
use kwall_filesystem::{evaluate_file_access, FileOp, FileWatchRule};
use kwall_identity::detect_privilege_escalation;
use kwall_process::ProcessPolicy;
use serde::{Deserialize, Serialize};

/// Runtime policy enforcing either audit-only alerts or active prevention.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RuntimeEngine {
    pub enforce: bool,
    pub process_policy: ProcessPolicy,
    pub file_rules: Vec<FileWatchRule>,
}

impl RuntimeEngine {
    pub fn evaluate_exec(&self, proc_ctx: &ProcessContext, prev_uid: u32) -> EnforcementAction {
        let priv_action = detect_privilege_escalation(prev_uid, proc_ctx.uid);
        let proc_action = self.process_policy.evaluate(proc_ctx);
        let decision = if proc_action == EnforcementAction::Deny {
            EnforcementAction::Deny
        } else if priv_action == EnforcementAction::Alert || proc_action == EnforcementAction::Alert
        {
            EnforcementAction::Alert
        } else {
            EnforcementAction::Allow
        };
        if !self.enforce && matches!(decision, EnforcementAction::Deny | EnforcementAction::Drop) {
            return EnforcementAction::Audit;
        }
        decision
    }

    pub fn evaluate_file(&self, path: &str, op: FileOp) -> EnforcementAction {
        let decision = evaluate_file_access(&self.file_rules, path, op);
        if !self.enforce && matches!(decision, EnforcementAction::Deny | EnforcementAction::Drop) {
            return EnforcementAction::Audit;
        }
        decision
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    #[test]
    fn downgrades_deny_to_audit_when_not_enforcing() {
        let mut denied = BTreeSet::new();
        denied.insert("sh".to_owned());
        let engine = RuntimeEngine {
            enforce: false,
            process_policy: ProcessPolicy {
                denied_comms: denied,
                alert_on_root_exec: false,
            },
            file_rules: Vec::new(),
        };
        let proc_ctx = ProcessContext {
            pid: 5,
            ppid: 1,
            uid: 1000,
            gid: 1000,
            comm: "sh".to_owned(),
            executable: None,
        };
        assert_eq!(
            engine.evaluate_exec(&proc_ctx, 1000),
            EnforcementAction::Audit
        );
    }
}
