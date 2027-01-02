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
#[cfg_attr(feature = "kube", derive(schemars::JsonSchema))]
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
#[cfg_attr(feature = "kube", derive(schemars::JsonSchema))]
pub struct Condition {
    pub condition_type: ConditionType,
    pub status: bool,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "kube", derive(schemars::JsonSchema))]
pub struct NodeRolloutStatus {
    pub total: u32,
    pub ready: u32,
    pub failed: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "kube", derive(schemars::JsonSchema))]
pub struct PolicyStatus {
    pub phase: String,
    pub observed_generation: u64,
    pub conditions: Vec<Condition>,
    pub nodes: NodeRolloutStatus,
}

/// Desired state for `KwallSecurityPolicy` (`security.kwall.io/v1alpha1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(
    feature = "kube",
    derive(kube::CustomResource, schemars::JsonSchema),
    kube(
        group = "security.kwall.io",
        version = "v1alpha1",
        kind = "KwallSecurityPolicy",
        namespaced,
        status = "PolicyStatus"
    )
)]
pub struct KwallSecurityPolicySpec {
    pub enabled: bool,
    pub enforcement_mode: String,
    pub ebpf_enabled: bool,
    pub automatic_blocking: bool,
}

impl KwallSecurityPolicySpec {
    /// Server-side validation of allowed enforcement modes (`audit` or `enforce`).
    pub fn validate(&self) -> Result<(), &'static str> {
        match self.enforcement_mode.as_str() {
            "audit" | "enforce" => Ok(()),
            _ => Err("enforcement_mode must be 'audit' or 'enforce'"),
        }
    }
}

/// Desired state for `KwallNetworkPolicy` (`network.kwall.io/v1alpha1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(
    feature = "kube",
    derive(kube::CustomResource, schemars::JsonSchema),
    kube(
        group = "network.kwall.io",
        version = "v1alpha1",
        kind = "KwallNetworkPolicy",
        namespaced,
        status = "PolicyStatus"
    )
)]
pub struct KwallNetworkPolicySpec {
    pub enabled: bool,
    pub ingress: bool,
    pub egress: bool,
    pub default_deny: bool,
}

/// Desired state for `KwallObservability` (`observability.kwall.io/v1alpha1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(
    feature = "kube",
    derive(kube::CustomResource, schemars::JsonSchema),
    kube(
        group = "observability.kwall.io",
        version = "v1alpha1",
        kind = "KwallObservability",
        namespaced,
        status = "PolicyStatus"
    )
)]
pub struct KwallObservabilitySpec {
    pub metrics_enabled: bool,
    pub tracing_enabled: bool,
    pub profiling_enabled: bool,
    pub sample_every_n: u32,
}

/// Desired state for `KwallDetectionRule` (`detection.kwall.io/v1alpha1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(
    feature = "kube",
    derive(kube::CustomResource, schemars::JsonSchema),
    kube(
        group = "detection.kwall.io",
        version = "v1alpha1",
        kind = "KwallDetectionRule",
        namespaced,
        status = "PolicyStatus"
    )
)]
pub struct KwallDetectionRuleSpec {
    pub enabled: bool,
    pub rule_id: String,
    pub severity: String,
}

/// Desired state for `KwallXDRPolicy` (`xdr.kwall.io/v1alpha1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(
    feature = "kube",
    derive(kube::CustomResource, schemars::JsonSchema),
    kube(
        group = "xdr.kwall.io",
        version = "v1alpha1",
        kind = "KwallXDRPolicy",
        namespaced,
        status = "PolicyStatus"
    )
)]
pub struct KwallXdrPolicySpec {
    pub enabled: bool,
    pub correlation_window_secs: u32,
}

/// Desired state for `KwallPlaybook` (`response.kwall.io/v1alpha1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(
    feature = "kube",
    derive(kube::CustomResource, schemars::JsonSchema),
    kube(
        group = "response.kwall.io",
        version = "v1alpha1",
        kind = "KwallPlaybook",
        namespaced,
        status = "PolicyStatus"
    )
)]
pub struct KwallPlaybookSpec {
    pub enabled: bool,
    pub dry_run: bool,
    pub max_retries: u32,
}

/// Desired state for `KwallAgent` (`system.kwall.io/v1alpha1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(
    feature = "kube",
    derive(kube::CustomResource, schemars::JsonSchema),
    kube(
        group = "system.kwall.io",
        version = "v1alpha1",
        kind = "KwallAgent",
        namespaced,
        status = "PolicyStatus"
    )
)]
pub struct KwallAgentSpec {
    pub enabled: bool,
    pub xdp: bool,
    pub tc: bool,
    pub kprobes: bool,
    pub tracepoints: bool,
    pub cgroup: bool,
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

    #[test]
    fn validates_security_policy_enforcement_mode() {
        let valid = KwallSecurityPolicySpec {
            enabled: true,
            enforcement_mode: "audit".to_owned(),
            ebpf_enabled: true,
            automatic_blocking: false,
        };
        assert!(valid.validate().is_ok());

        let invalid = KwallSecurityPolicySpec {
            enforcement_mode: "invalid".to_owned(),
            ..valid
        };
        assert!(invalid.validate().is_err());
    }
}
