//! SOAR playbook engine and RBAC-authorized response execution with dry-run & audit trail.
//!
//! Uses RBAC exclusively (`Permission::ExecuteResponse`); defaults to safe dry-run execution.

use kwall_common::{Permission, Role, TimestampNs};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Supported automated/authorized response actions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResponseAction {
    BlockIp,
    DenyFlow,
    KillProcess,
    IsolateWorkload,
    RevokeAccess,
    ApplyPolicy,
}

/// Declarative SOAR playbook definition.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Playbook {
    pub id: String,
    pub name: String,
    pub actions: Vec<ResponseAction>,
    /// When `false`, execution records a dry-run audit entry without mutating enforcement state.
    pub automatic_blocking: bool,
}

/// Immutable execution record suitable for audit storage and rollback tracking.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutionRecord {
    pub playbook_id: String,
    pub action: ResponseAction,
    pub target: String,
    pub actor_role: Role,
    pub dry_run: bool,
    pub timestamp: TimestampNs,
}

/// SOAR authorization and execution errors.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum SoarError {
    #[error("role {0:?} lacks Permission::ExecuteResponse")]
    Unauthorized(Role),
}

/// Execute a playbook on behalf of `actor_role` with strict RBAC enforcement.
pub fn execute_playbook(
    playbook: &Playbook,
    actor_role: Role,
    target: &str,
    now: TimestampNs,
) -> Result<Vec<ExecutionRecord>, SoarError> {
    if !actor_role.allows(Permission::ExecuteResponse) {
        return Err(SoarError::Unauthorized(actor_role));
    }
    let records = playbook
        .actions
        .iter()
        .map(|action| ExecutionRecord {
            playbook_id: playbook.id.clone(),
            action: *action,
            target: target.to_owned(),
            actor_role,
            dry_run: !playbook.automatic_blocking,
            timestamp: now,
        })
        .collect();
    Ok(records)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_unauthorized_role_and_respects_dry_run() -> Result<(), SoarError> {
        let pb = Playbook {
            id: "pb-block-ip".to_owned(),
            name: "Block malicious IP".to_owned(),
            actions: vec![ResponseAction::BlockIp],
            automatic_blocking: false,
        };
        assert_eq!(
            execute_playbook(
                &pb,
                Role::Analyst,
                "198.51.100.5",
                TimestampNs::from_secs(1)
            ),
            Err(SoarError::Unauthorized(Role::Analyst))
        );
        let recs = execute_playbook(
            &pb,
            Role::Operator,
            "198.51.100.5",
            TimestampNs::from_secs(2),
        )?;
        assert_eq!(recs.len(), 1);
        assert!(recs[0].dry_run);
        Ok(())
    }
}
