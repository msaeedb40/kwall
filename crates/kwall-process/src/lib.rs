//! Process lifecycle and suspicious execution monitoring.

use kwall_core::{EnforcementAction, ProcessContext};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// Policy blocking or alerting on disallowed process executable names.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ProcessPolicy {
    pub denied_comms: BTreeSet<String>,
    pub alert_on_root_exec: bool,
}

impl ProcessPolicy {
    pub fn evaluate(&self, proc_ctx: &ProcessContext) -> EnforcementAction {
        if self.denied_comms.contains(&proc_ctx.comm) {
            return EnforcementAction::Deny;
        }
        if self.alert_on_root_exec && proc_ctx.uid == 0 {
            return EnforcementAction::Alert;
        }
        EnforcementAction::Allow
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn denies_configured_process_name() {
        let mut denied = BTreeSet::new();
        denied.insert("nc".to_owned());
        let policy = ProcessPolicy {
            denied_comms: denied,
            alert_on_root_exec: true,
        };
        let ctx = ProcessContext {
            pid: 100,
            ppid: 1,
            uid: 1000,
            gid: 1000,
            comm: "nc".to_owned(),
            executable: Some("/usr/bin/nc".to_owned()),
        };
        assert_eq!(policy.evaluate(&ctx), EnforcementAction::Deny);
    }
}
