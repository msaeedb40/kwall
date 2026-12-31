use kwall_common::Role;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditLog {
    pub actor_role: Role,
    pub action: String,
    pub target: String,
    pub allowed: bool,
    pub timestamp_ns: u64,
}
