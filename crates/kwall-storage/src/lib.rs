//! Storage contracts separating hot operational state (PostgreSQL),
//! time-series metrics export, and cold/object storage archival.
//!
//! All numeric fields use explicit fixed-width integers (no `usize`/`isize`).

use kwall_common::{AgentId, EventId, HostId, IncidentId, PolicyId, Role, TimestampNs};
use kwall_core::{EventSeverity, UnifiedEvent};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::Mutex;
use thiserror::Error;

/// Initial PostgreSQL DDL migration embedded for controlled startup migrations.
pub const INITIAL_POSTGRES_MIGRATION: &str = include_str!("../migrations/0001_initial.sql");

/// Registered node agent record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentRecord {
    pub agent_id: AgentId,
    pub host_id: HostId,
    pub version: String,
    pub healthy: bool,
    pub last_seen: TimestampNs,
}

/// Stored security/observability policy record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyRecord {
    pub policy_id: PolicyId,
    pub name: String,
    pub enabled: bool,
    pub version: u32,
    pub body_json: String,
    pub updated_at: TimestampNs,
}

/// XDR incident lifecycle status.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IncidentStatus {
    Open,
    Triaging,
    Contained,
    Resolved,
}

/// Stored XDR incident summary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IncidentRecord {
    pub incident_id: IncidentId,
    pub title: String,
    pub severity: EventSeverity,
    pub status: IncidentStatus,
    pub created_at: TimestampNs,
    pub updated_at: TimestampNs,
}

/// Immutable RBAC/response audit record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditRecord {
    pub record_id: String,
    pub actor_role: Role,
    pub action: String,
    pub target: String,
    pub allowed: bool,
    pub timestamp: TimestampNs,
}

/// Storage layer errors.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum StorageError {
    #[error("record not found: {0}")]
    NotFound(String),
    #[error("storage lock poisoned")]
    LockPoisoned,
    #[error("storage backend error: {0}")]
    Backend(String),
}

/// Hot operational state repository contract (implemented by PostgreSQL in production).
pub trait OperationalStore: Send + Sync {
    fn upsert_agent(&self, agent: AgentRecord) -> Result<(), StorageError>;
    fn list_agents(&self) -> Result<Vec<AgentRecord>, StorageError>;

    fn upsert_policy(&self, policy: PolicyRecord) -> Result<(), StorageError>;
    fn get_policy(&self, id: &PolicyId) -> Result<Option<PolicyRecord>, StorageError>;

    fn store_alert(&self, event: UnifiedEvent) -> Result<(), StorageError>;
    fn get_alert(&self, id: &EventId) -> Result<Option<UnifiedEvent>, StorageError>;

    fn upsert_incident(&self, incident: IncidentRecord) -> Result<(), StorageError>;
    fn list_incidents(&self) -> Result<Vec<IncidentRecord>, StorageError>;

    fn append_audit(&self, record: AuditRecord) -> Result<(), StorageError>;
    fn list_audit(&self) -> Result<Vec<AuditRecord>, StorageError>;
}

/// Cold/object storage archival contract for compressed event batches.
pub trait ObjectArchive: Send + Sync {
    fn archive_batch(&self, partition_key: &str, payload: &[u8]) -> Result<u64, StorageError>;
}

/// In-memory reference implementation of [`OperationalStore`] for unit/integration tests.
#[derive(Debug, Default)]
pub struct InMemoryStore {
    agents: Mutex<BTreeMap<String, AgentRecord>>,
    policies: Mutex<BTreeMap<String, PolicyRecord>>,
    alerts: Mutex<BTreeMap<String, UnifiedEvent>>,
    incidents: Mutex<BTreeMap<String, IncidentRecord>>,
    audit: Mutex<Vec<AuditRecord>>,
}

impl InMemoryStore {
    pub fn new() -> Self {
        Self::default()
    }
}

impl OperationalStore for InMemoryStore {
    fn upsert_agent(&self, agent: AgentRecord) -> Result<(), StorageError> {
        self.agents
            .lock()
            .map_err(|_| StorageError::LockPoisoned)?
            .insert(agent.agent_id.as_str().to_owned(), agent);
        Ok(())
    }

    fn list_agents(&self) -> Result<Vec<AgentRecord>, StorageError> {
        Ok(self
            .agents
            .lock()
            .map_err(|_| StorageError::LockPoisoned)?
            .values()
            .cloned()
            .collect())
    }

    fn upsert_policy(&self, policy: PolicyRecord) -> Result<(), StorageError> {
        self.policies
            .lock()
            .map_err(|_| StorageError::LockPoisoned)?
            .insert(policy.policy_id.as_str().to_owned(), policy);
        Ok(())
    }

    fn get_policy(&self, id: &PolicyId) -> Result<Option<PolicyRecord>, StorageError> {
        Ok(self
            .policies
            .lock()
            .map_err(|_| StorageError::LockPoisoned)?
            .get(id.as_str())
            .cloned())
    }

    fn store_alert(&self, event: UnifiedEvent) -> Result<(), StorageError> {
        self.alerts
            .lock()
            .map_err(|_| StorageError::LockPoisoned)?
            .insert(event.event_id.as_str().to_owned(), event);
        Ok(())
    }

    fn get_alert(&self, id: &EventId) -> Result<Option<UnifiedEvent>, StorageError> {
        Ok(self
            .alerts
            .lock()
            .map_err(|_| StorageError::LockPoisoned)?
            .get(id.as_str())
            .cloned())
    }

    fn upsert_incident(&self, incident: IncidentRecord) -> Result<(), StorageError> {
        self.incidents
            .lock()
            .map_err(|_| StorageError::LockPoisoned)?
            .insert(incident.incident_id.as_str().to_owned(), incident);
        Ok(())
    }

    fn list_incidents(&self) -> Result<Vec<IncidentRecord>, StorageError> {
        Ok(self
            .incidents
            .lock()
            .map_err(|_| StorageError::LockPoisoned)?
            .values()
            .cloned()
            .collect())
    }

    fn append_audit(&self, record: AuditRecord) -> Result<(), StorageError> {
        self.audit
            .lock()
            .map_err(|_| StorageError::LockPoisoned)?
            .push(record);
        Ok(())
    }

    fn list_audit(&self) -> Result<Vec<AuditRecord>, StorageError> {
        Ok(self
            .audit
            .lock()
            .map_err(|_| StorageError::LockPoisoned)?
            .clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn migration_contains_expected_tables() {
        assert!(INITIAL_POSTGRES_MIGRATION.contains("kwall_agents"));
        assert!(INITIAL_POSTGRES_MIGRATION.contains("kwall_policies"));
        assert!(INITIAL_POSTGRES_MIGRATION.contains("kwall_alerts"));
        assert!(INITIAL_POSTGRES_MIGRATION.contains("kwall_incidents"));
        assert!(INITIAL_POSTGRES_MIGRATION.contains("kwall_audit_records"));
    }

    #[test]
    fn in_memory_store_persists_records() -> Result<(), Box<dyn std::error::Error>> {
        let store = InMemoryStore::new();
        let policy_id = PolicyId::new("pol-1")?;
        store.upsert_policy(PolicyRecord {
            policy_id: policy_id.clone(),
            name: "prod-default".to_owned(),
            enabled: true,
            version: 1,
            body_json: "{}".to_owned(),
            updated_at: TimestampNs::from_secs(10),
        })?;
        assert!(store.get_policy(&policy_id)?.is_some());

        store.append_audit(AuditRecord {
            record_id: "aud-1".to_owned(),
            actor_role: Role::Operator,
            action: "policy.apply".to_owned(),
            target: "pol-1".to_owned(),
            allowed: true,
            timestamp: TimestampNs::from_secs(11),
        })?;
        assert_eq!(store.list_audit()?.len(), 1);
        Ok(())
    }
}
