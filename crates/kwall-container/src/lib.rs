//! Container metadata resolution from kernel `cgroup_id` values.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Enriched container runtime metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContainerInfo {
    pub container_id: String,
    pub image: String,
    pub runtime: String,
}

/// Lightweight cache mapping `cgroup_id` to container metadata.
#[derive(Debug, Default)]
pub struct ContainerRegistry {
    by_cgroup: BTreeMap<u64, ContainerInfo>,
}

impl ContainerRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&mut self, cgroup_id: u64, info: ContainerInfo) {
        self.by_cgroup.insert(cgroup_id, info);
    }

    pub fn lookup(&self, cgroup_id: u64) -> Option<&ContainerInfo> {
        self.by_cgroup.get(&cgroup_id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_container_by_cgroup_id() {
        let mut reg = ContainerRegistry::new();
        reg.insert(
            99,
            ContainerInfo {
                container_id: "ctr-1".to_owned(),
                image: "ghcr.io/kwall/api:0.1".to_owned(),
                runtime: "containerd".to_owned(),
            },
        );
        assert_eq!(
            reg.lookup(99).map(|c| c.container_id.as_str()),
            Some("ctr-1")
        );
    }
}
