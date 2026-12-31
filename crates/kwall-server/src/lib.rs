//! kWALL control plane server coordinating registered node agents and policies.

use kwall_common::{AgentId, HostId, TimestampNs};
use kwall_storage::{AgentRecord, OperationalStore, StorageError};

/// Control-plane agent registry backed by an [`OperationalStore`].
#[derive(Debug)]
pub struct ControlPlane<S: OperationalStore> {
    store: S,
}

impl<S: OperationalStore> ControlPlane<S> {
    pub fn new(store: S) -> Self {
        Self { store }
    }

    pub fn register_agent(
        &self,
        agent_id: AgentId,
        host_id: HostId,
        version: impl Into<String>,
        now: TimestampNs,
    ) -> Result<(), StorageError> {
        self.store.upsert_agent(AgentRecord {
            agent_id,
            host_id,
            version: version.into(),
            healthy: true,
            last_seen: now,
        })
    }

    pub fn list_agents(&self) -> Result<Vec<AgentRecord>, StorageError> {
        self.store.list_agents()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kwall_storage::InMemoryStore;

    #[test]
    fn registers_and_lists_agents() -> Result<(), Box<dyn std::error::Error>> {
        let cp = ControlPlane::new(InMemoryStore::new());
        cp.register_agent(
            AgentId::new("agent-1")?,
            HostId::new("node-1")?,
            "0.1.0",
            TimestampNs::from_secs(10),
        )?;
        assert_eq!(cp.list_agents()?.len(), 1);
        Ok(())
    }
}
