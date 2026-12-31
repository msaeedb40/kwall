//! Identity security: privilege escalation detection and RBAC-only authorization.
//!
//! Note: kWALL uses RBAC exclusively. ABAC is intentionally excluded.

use kwall_common::{Permission, Role};
use kwall_core::EnforcementAction;
use serde::{Deserialize, Serialize};

/// Authenticated principal used for control-plane RBAC checks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Principal {
    pub subject: String,
    pub role: Role,
}

/// Deterministic RBAC authorization check (no ABAC).
pub fn authorize_rbac(principal: &Principal, permission: Permission) -> bool {
    principal.role.allows(permission)
}

/// Detects unexpected UID transitions to root (e.g., potential privilege escalation).
pub fn detect_privilege_escalation(old_uid: u32, new_uid: u32) -> EnforcementAction {
    if old_uid != 0 && new_uid == 0 {
        EnforcementAction::Alert
    } else {
        EnforcementAction::Allow
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rbac_enforces_least_privilege() {
        let viewer = Principal {
            subject: "alice".to_owned(),
            role: Role::Viewer,
        };
        assert!(authorize_rbac(&viewer, Permission::ReadTelemetry));
        assert!(!authorize_rbac(&viewer, Permission::ManagePolicies));
    }

    #[test]
    fn detects_non_root_to_root_transition() {
        assert_eq!(
            detect_privilege_escalation(1000, 0),
            EnforcementAction::Alert
        );
        assert_eq!(detect_privilege_escalation(0, 0), EnforcementAction::Allow);
    }
}
