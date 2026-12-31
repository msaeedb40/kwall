//! File access monitoring and File Integrity Monitoring (FIM) primitives.

use kwall_core::EnforcementAction;
use serde::{Deserialize, Serialize};

/// Type of filesystem operation observed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FileOp {
    Open,
    Read,
    Write,
    Unlink,
    Chmod,
}

/// Protected path rule for unauthorized access and FIM detection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileWatchRule {
    pub path_prefix: String,
    pub read_only: bool,
    pub action: EnforcementAction,
}

/// Evaluates a file operation against configured watch rules.
pub fn evaluate_file_access(rules: &[FileWatchRule], path: &str, op: FileOp) -> EnforcementAction {
    for rule in rules {
        if path.starts_with(&rule.path_prefix) {
            if rule.read_only && matches!(op, FileOp::Write | FileOp::Unlink | FileOp::Chmod) {
                return rule.action;
            }
            if !rule.read_only {
                return rule.action;
            }
        }
    }
    EnforcementAction::Allow
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flags_write_to_read_only_sensitive_path() {
        let rules = vec![FileWatchRule {
            path_prefix: "/etc/shadow".to_owned(),
            read_only: true,
            action: EnforcementAction::Alert,
        }];
        assert_eq!(
            evaluate_file_access(&rules, "/etc/shadow", FileOp::Write),
            EnforcementAction::Alert
        );
        assert_eq!(
            evaluate_file_access(&rules, "/etc/shadow", FileOp::Open),
            EnforcementAction::Allow
        );
    }
}
