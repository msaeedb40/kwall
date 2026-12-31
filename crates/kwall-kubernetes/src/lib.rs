//! Optional Kubernetes workload metadata enrichment.
//!
//! Gracefully disabled on standalone Linux hosts (keeps core engine K8s-independent).

use kwall_core::KubernetesContext;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Maps container IDs to Kubernetes Pod/Namespace context when running in-cluster.
#[derive(Debug, Default, Serialize, Deserialize)]
pub struct WorkloadDirectory {
    enabled: bool,
    by_container: BTreeMap<String, KubernetesContext>,
}

impl WorkloadDirectory {
    pub fn standalone() -> Self {
        Self {
            enabled: false,
            by_container: BTreeMap::new(),
        }
    }

    pub fn in_cluster() -> Self {
        Self {
            enabled: true,
            by_container: BTreeMap::new(),
        }
    }

    pub fn is_enabled(&self) -> bool {
        self.enabled
    }

    pub fn register(&mut self, container_id: String, ctx: KubernetesContext) {
        if self.enabled {
            self.by_container.insert(container_id, ctx);
        }
    }

    pub fn lookup(&self, container_id: &str) -> Option<&KubernetesContext> {
        if !self.enabled {
            return None;
        }
        self.by_container.get(container_id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn standalone_mode_ignores_k8s_lookups() {
        let mut dir = WorkloadDirectory::standalone();
        dir.register(
            "ctr-1".to_owned(),
            KubernetesContext {
                namespace: "default".to_owned(),
                pod_name: "web-0".to_owned(),
                service_account: None,
                node_name: None,
            },
        );
        assert!(!dir.is_enabled());
        assert!(dir.lookup("ctr-1").is_none());
    }
}
