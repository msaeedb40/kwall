//! Common primitives, strong identifiers, timestamps, and RBAC types for kWALL.
//!
//! All domain and wire-facing integer types use explicit fixed widths (`u8`..`u64`, `i32`..`i64`)
//! rather than `usize`/`isize` to remain architecture-independent.

use serde::{Deserialize, Serialize};
use std::fmt;
use thiserror::Error;

/// Nanoseconds since Unix epoch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[repr(transparent)]
pub struct TimestampNs(pub u64);

impl TimestampNs {
    pub const ZERO: Self = Self(0);

    pub const fn as_nanos(self) -> u64 {
        self.0
    }

    pub const fn from_secs(secs: u64) -> Self {
        Self(secs.saturating_mul(1_000_000_000))
    }
}

macro_rules! define_id {
    ($name:ident, $doc:literal) => {
        #[doc = $doc]
        #[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
        #[repr(transparent)]
        pub struct $name(pub String);

        impl $name {
            pub fn new(value: impl Into<String>) -> Result<Self, CommonError> {
                let value = value.into();
                if value.trim().is_empty() {
                    return Err(CommonError::EmptyIdentifier(stringify!($name)));
                }
                Ok(Self(value))
            }

            pub fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }
    };
}

define_id!(EventId, "Unique identifier for a kWALL unified event.");
define_id!(HostId, "Unique identifier for a monitored Linux host.");
define_id!(FlowId, "Unique identifier for a network flow.");
define_id!(
    PolicyId,
    "Unique identifier for a security or observability policy."
);
define_id!(IncidentId, "Unique identifier for an XDR incident.");
define_id!(AgentId, "Unique identifier for a kwall-agent instance.");

/// Errors produced by shared primitives.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum CommonError {
    #[error("{0} must not be empty")]
    EmptyIdentifier(&'static str),
}

/// Platform RBAC role (kWALL uses RBAC exclusively; ABAC is intentionally excluded).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    Viewer,
    Analyst,
    Operator,
    Admin,
}

/// Platform RBAC permission granted to a [`Role`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Permission {
    ReadTelemetry,
    ReadSecurityEvents,
    ManagePolicies,
    ManageIncidents,
    ExecuteResponse,
    ManageCluster,
}

impl Role {
    /// Returns whether this role grants the requested RBAC permission.
    pub const fn allows(self, permission: Permission) -> bool {
        matches!(
            (self, permission),
            (Self::Admin, _)
                | (
                    Self::Operator,
                    Permission::ReadTelemetry
                        | Permission::ReadSecurityEvents
                        | Permission::ManagePolicies
                        | Permission::ManageIncidents
                        | Permission::ExecuteResponse
                )
                | (
                    Self::Analyst,
                    Permission::ReadTelemetry
                        | Permission::ReadSecurityEvents
                        | Permission::ManageIncidents
                )
                | (Self::Viewer, Permission::ReadTelemetry)
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn id_rejects_empty_values() {
        assert_eq!(
            EventId::new("   "),
            Err(CommonError::EmptyIdentifier("EventId"))
        );
        let id = HostId::new("node-01");
        assert!(id.is_ok());
        assert_eq!(id.map(|v| v.to_string()).ok().as_deref(), Some("node-01"));
    }

    #[test]
    fn rbac_role_matrix() {
        assert!(Role::Viewer.allows(Permission::ReadTelemetry));
        assert!(!Role::Viewer.allows(Permission::ExecuteResponse));
        assert!(Role::Analyst.allows(Permission::ManageIncidents));
        assert!(!Role::Analyst.allows(Permission::ManagePolicies));
        assert!(Role::Operator.allows(Permission::ExecuteResponse));
        assert!(!Role::Operator.allows(Permission::ManageCluster));
        assert!(Role::Admin.allows(Permission::ManageCluster));
    }

    #[test]
    fn timestamp_from_secs() {
        assert_eq!(TimestampNs::from_secs(2).as_nanos(), 2_000_000_000);
    }
}
