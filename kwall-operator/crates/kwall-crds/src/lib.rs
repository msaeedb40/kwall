//! kWALL Kubernetes CRD definitions (desired state only — never high-volume telemetry).
//!
//! Uses explicit fixed-width integers (`u32`, `u64`) for all counts and generations.

use serde::{Deserialize, Serialize};

/// Canonical kWALL CRD API groups.
pub const API_GROUPS: &[&str] = &[
    "security.kwall.io",
    "network.kwall.io",
    "observability.kwall.io",
    "detection.kwall.io",
    "response.kwall.io",
    "xdr.kwall.io",
    "system.kwall.io",
];

/// Standard CRD condition types reported by kWALL controllers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ConditionType {
    Accepted,
    Ready,
    ProgramLoaded,
    ProgramAttached,
    Enforced,
    Degraded,
    Failed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Condition {
    pub condition_type: ConditionType,
    pub status: bool,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeRolloutStatus {
    pub total: u32,
    pub ready: u32,
    pub failed: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyStatus {
    pub phase: String,
    pub observed_generation: u64,
    pub conditions: Vec<Condition>,
    pub nodes: NodeRolloutStatus,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KwallSecurityPolicySpec {
    pub enabled: bool,
    pub enforcement_mode: String,
    pub ebpf_enabled: bool,
    pub automatic_blocking: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defines_all_seven_api_groups() {
        assert_eq!(API_GROUPS.len(), 7);
        assert!(API_GROUPS.contains(&"security.kwall.io"));
        assert!(API_GROUPS.contains(&"system.kwall.io"));
    }
}
