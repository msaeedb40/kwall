//! kWALL node agent (standalone Linux & Kubernetes DaemonSet).

use kwall_config::KwallConfig;
use kwall_ebpf_verifier::PreflightReport;
use kwall_pipeline::{BoundedEventQueue, PipelineError};
use serde::{Deserialize, Serialize};

/// Startup summary produced by the node agent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentStatus {
    pub node_name: String,
    pub ringbuf_supported: bool,
    pub fentry_supported: bool,
    pub queue_capacity: u32,
    pub standalone: bool,
}

/// Core node agent runtime state (independent of Kubernetes).
#[derive(Debug)]
pub struct AgentRuntime {
    pub status: AgentStatus,
    pub queue: BoundedEventQueue,
}

impl AgentRuntime {
    pub fn bootstrap(
        config: &KwallConfig,
        preflight: &PreflightReport,
        standalone: bool,
    ) -> Result<Self, PipelineError> {
        let queue = BoundedEventQueue::new(
            config.pipeline.ring_buffer_queue_capacity,
            config.pipeline.prioritize_security_events,
        )?;
        Ok(Self {
            status: AgentStatus {
                node_name: config.node_name.clone(),
                ringbuf_supported: preflight.ringbuf_supported,
                fentry_supported: preflight.fentry_supported,
                queue_capacity: config.pipeline.ring_buffer_queue_capacity,
                standalone,
            },
            queue,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kwall_ebpf_verifier::KernelVersion;

    #[test]
    fn bootstraps_in_standalone_linux_mode() -> Result<(), Box<dyn std::error::Error>> {
        let cfg = KwallConfig::from_toml_str("node_name = \"standalone-01\"\n")?;
        let preflight = PreflightReport::from_facts(
            Some(KernelVersion {
                major: 6,
                minor: 1,
                patch: 0,
            }),
            true,
            false,
        );
        let runtime = AgentRuntime::bootstrap(&cfg, &preflight, true)?;
        assert!(runtime.status.standalone);
        assert!(runtime.status.ringbuf_supported);
        assert_eq!(runtime.status.queue_capacity, 16_384);
        Ok(())
    }
}
