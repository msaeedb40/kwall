//! Core domain contracts and the Unified Event Schema shared between
//! kWALL's security and observability pipelines.
//!
//! All numeric fields use explicit fixed-width integers (no `usize`/`isize`).

use kwall_common::{EventId, FlowId, HostId, PolicyId, Role, TimestampNs};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// High-level classification of a unified event.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventCategory {
    Network,
    Dns,
    Kernel,
    Process,
    Syscall,
    Filesystem,
    Container,
    Kubernetes,
    Application,
    Identity,
    Observability,
    Threat,
    Audit,
}

/// Event severity level shared by security alerts and observability events.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventSeverity {
    Trace,
    Info,
    Low,
    Medium,
    High,
    Critical,
}

/// Enforcement decision for fast-path or control-plane policy evaluation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EnforcementAction {
    Allow,
    Audit,
    Alert,
    Drop,
    Deny,
    Isolate,
}

/// Process lineage metadata attached to an event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessContext {
    pub pid: u32,
    pub ppid: u32,
    pub uid: u32,
    pub gid: u32,
    pub comm: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub executable: Option<String>,
}

/// Kubernetes workload metadata attached when running in a cluster.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KubernetesContext {
    pub namespace: String,
    pub pod_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_account: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_name: Option<String>,
}

/// Security context attached to an event (RBAC-based; no ABAC).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecurityContext {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_id: Option<PolicyId>,
    pub action: EnforcementAction,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor_role: Option<Role>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mitre_technique: Option<String>,
    pub risk_score: u8,
}

/// OpenTelemetry-compatible distributed trace context.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TraceContext {
    pub trace_id: String,
    pub span_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_span_id: Option<String>,
    pub trace_flags: u8,
}

/// Unified event schema shared across security, observability, XDR, and SOAR.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnifiedEvent {
    pub schema_version: u16,
    pub event_id: EventId,
    pub timestamp: TimestampNs,
    pub host_id: HostId,
    pub category: EventCategory,
    pub severity: EventSeverity,
    pub summary: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process: Option<ProcessContext>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub container_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kubernetes: Option<KubernetesContext>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub flow_id: Option<FlowId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub security_context: Option<SecurityContext>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trace_context: Option<TraceContext>,
}

impl UnifiedEvent {
    pub const CURRENT_SCHEMA_VERSION: u16 = 1;
}

/// Errors produced by core pipeline interfaces.
#[derive(Debug, Error)]
pub enum CoreError {
    #[error("pipeline queue full (capacity: {capacity})")]
    QueueFull { capacity: u32 },
    #[error("policy evaluation failed: {0}")]
    PolicyError(String),
    #[error("export failed: {0}")]
    ExportError(String),
    #[error("response execution rejected: {0}")]
    ResponseRejected(String),
}

/// Trait implemented by kernel or user-space event producers.
pub trait EventSource: Send {
    fn next_batch(&mut self, max_events: u32) -> Result<Vec<UnifiedEvent>, CoreError>;
}

/// Trait implemented by enrichment, filtering, and analytics stages.
pub trait EventProcessor: Send + Sync {
    fn process(&self, event: UnifiedEvent) -> Result<Option<UnifiedEvent>, CoreError>;
}

/// Trait implemented by security policy engines.
pub trait PolicyEvaluator: Send + Sync {
    fn evaluate(&self, event: &UnifiedEvent) -> Result<EnforcementAction, CoreError>;
}

/// Trait implemented by exporters (Prometheus, OTLP, JSON, storage sinks).
pub trait EventExporter: Send + Sync {
    fn export(&self, events: &[UnifiedEvent]) -> Result<(), CoreError>;
}

/// Trait implemented by authorized SOAR response executors.
pub trait ResponseExecutor: Send + Sync {
    fn execute(&self, action: EnforcementAction, target: &str) -> Result<(), CoreError>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unified_event_serde_round_trip() -> Result<(), Box<dyn std::error::Error>> {
        let event = UnifiedEvent {
            schema_version: UnifiedEvent::CURRENT_SCHEMA_VERSION,
            event_id: EventId::new("evt-001")?,
            timestamp: TimestampNs::from_secs(1_735_640_000),
            host_id: HostId::new("worker-01")?,
            category: EventCategory::Network,
            severity: EventSeverity::High,
            summary: "Unusual outbound TCP connection detected".to_owned(),
            process: Some(ProcessContext {
                pid: 4210,
                ppid: 1,
                uid: 0,
                gid: 0,
                comm: "curl".to_owned(),
                executable: Some("/usr/bin/curl".to_owned()),
            }),
            container_id: Some("container-abc123".to_owned()),
            kubernetes: Some(KubernetesContext {
                namespace: "prod".to_owned(),
                pod_name: "api-7f9b".to_owned(),
                service_account: Some("api-sa".to_owned()),
                node_name: Some("worker-01".to_owned()),
            }),
            flow_id: Some(FlowId::new("flow-999")?),
            security_context: Some(SecurityContext {
                policy_id: Some(PolicyId::new("pol-egress-01")?),
                action: EnforcementAction::Alert,
                rule_name: Some("block-unknown-egress".to_owned()),
                actor_role: Some(Role::Operator),
                mitre_technique: Some("T1071".to_owned()),
                risk_score: 82,
            }),
            trace_context: Some(TraceContext {
                trace_id: "4bf92f3577b34da6a3ce929d0e0e4736".to_owned(),
                span_id: "00f067aa0ba902b7".to_owned(),
                parent_span_id: None,
                trace_flags: 1,
            }),
        };

        let json = serde_json::to_string(&event)?;
        let decoded: UnifiedEvent = serde_json::from_str(&json)?;
        assert_eq!(event, decoded);
        Ok(())
    }
}
