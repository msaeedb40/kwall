//! kWALL node agent (standalone Linux & Kubernetes DaemonSet).
//!
//! Connects the bounded unified event pipeline (`kwall-pipeline`) with
//! observability sampling and latency tracking (`kwall-observability`) without
//! requiring Kubernetes.

use kwall_config::KwallConfig;
use kwall_core::UnifiedEvent;
use kwall_ebpf_verifier::PreflightReport;
use kwall_observability::profiling::latency::LatencyPercentiles;
use kwall_observability::sampling::AdaptiveSampler;
use kwall_pipeline::{BoundedEventQueue, EventFanOut, PipelineError, PipelineStats};
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;

const MAX_LATENCY_SAMPLES: usize = 256;

/// Startup summary produced by the node agent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentStatus {
    pub node_name: String,
    pub ringbuf_supported: bool,
    pub fentry_supported: bool,
    pub queue_capacity: u32,
    pub standalone: bool,
}

/// Summary returned after processing one bounded batch through sampling & fan-out.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct BatchSummary {
    pub drained: u32,
    pub kept: u32,
    pub sampled_out: u32,
    pub queue_stats: PipelineStats,
}

/// Core node agent runtime state (independent of Kubernetes).
#[derive(Debug)]
pub struct AgentRuntime {
    pub status: AgentStatus,
    pub queue: BoundedEventQueue,
    pub sampler: AdaptiveSampler,
    sequence: u64,
    latency_samples_us: VecDeque<u64>,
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
            sampler: AdaptiveSampler { every_n: 1 },
            sequence: 0,
            latency_samples_us: VecDeque::with_capacity(MAX_LATENCY_SAMPLES),
        })
    }

    /// Configure adaptive sampling rate for low-severity telemetry (1 = keep all).
    pub fn set_sample_rate(&mut self, every_n: u32) {
        self.sampler.every_n = every_n.max(1);
    }

    /// Enqueue a single unified event into the bounded, priority-aware queue.
    pub fn ingest(&self, event: UnifiedEvent) -> Result<(), PipelineError> {
        self.queue.push(event)
    }

    /// Record a pipeline processing latency sample in microseconds (bounded window).
    pub fn record_latency_us(&mut self, duration_us: u64) {
        if self.latency_samples_us.len() >= MAX_LATENCY_SAMPLES {
            self.latency_samples_us.pop_front();
        }
        self.latency_samples_us.push_back(duration_us);
    }

    /// Compute p95/p99 latency percentiles over the bounded sample window.
    pub fn latency_percentiles(&self) -> Option<LatencyPercentiles> {
        let samples: Vec<u64> = self.latency_samples_us.iter().copied().collect();
        LatencyPercentiles::from_samples(&samples)
    }

    /// Drain up to `max_events`, apply adaptive sampling (never dropping High/Critical),
    /// and dispatch kept events to the unified [`EventFanOut`].
    pub fn process_batch(
        &mut self,
        max_events: u32,
        fanout: &EventFanOut,
    ) -> Result<BatchSummary, PipelineError> {
        let batch = self.queue.drain_batch(max_events)?;
        let drained = u32::try_from(batch.len()).unwrap_or(u32::MAX);
        let mut kept_events = Vec::with_capacity(batch.len());
        let mut sampled_out: u32 = 0;

        for event in batch {
            self.sequence = self.sequence.saturating_add(1);
            if self.sampler.keep(&event, self.sequence) {
                kept_events.push(event);
            } else {
                sampled_out = sampled_out.saturating_add(1);
            }
        }

        if !kept_events.is_empty() {
            fanout.dispatch(&kept_events)?;
        }

        let kept = u32::try_from(kept_events.len()).unwrap_or(u32::MAX);
        let queue_stats = self.queue.stats()?;
        Ok(BatchSummary {
            drained,
            kept,
            sampled_out,
            queue_stats,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kwall_common::{EventId, HostId, TimestampNs};
    use kwall_core::{CoreError, EventCategory, EventExporter, EventSeverity};
    use kwall_ebpf_verifier::KernelVersion;
    use kwall_pipeline::{SinkFilter, SinkKind};
    use std::sync::{Arc, Mutex};

    #[derive(Default)]
    struct CapturingExporter {
        events: Mutex<Vec<UnifiedEvent>>,
    }

    impl EventExporter for CapturingExporter {
        fn export(&self, events: &[UnifiedEvent]) -> Result<(), CoreError> {
            let mut guard = self
                .events
                .lock()
                .map_err(|_| CoreError::ExportError("lock poisoned".to_owned()))?;
            guard.extend_from_slice(events);
            Ok(())
        }
    }

    fn make_event(
        id: &str,
        category: EventCategory,
        severity: EventSeverity,
    ) -> Result<UnifiedEvent, kwall_common::CommonError> {
        Ok(UnifiedEvent {
            schema_version: UnifiedEvent::CURRENT_SCHEMA_VERSION,
            event_id: EventId::new(id)?,
            timestamp: TimestampNs::from_secs(100),
            host_id: HostId::new("standalone-01")?,
            category,
            severity,
            summary: format!("event {id}"),
            process: None,
            container_id: None,
            kubernetes: None,
            flow_id: None,
            security_context: None,
            trace_context: None,
        })
    }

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

    #[test]
    fn process_batch_preserves_critical_and_tracks_latency(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let cfg = KwallConfig::from_toml_str("node_name = \"standalone-01\"\n")?;
        let preflight = PreflightReport::from_facts(
            Some(KernelVersion {
                major: 6,
                minor: 6,
                patch: 0,
            }),
            true,
            true,
        );
        let mut runtime = AgentRuntime::bootstrap(&cfg, &preflight, true)?;
        runtime.set_sample_rate(10);

        runtime.ingest(make_event(
            "info-1",
            EventCategory::Observability,
            EventSeverity::Info,
        )?)?;
        runtime.ingest(make_event(
            "crit-1",
            EventCategory::Threat,
            EventSeverity::Critical,
        )?)?;

        let exporter = Arc::new(CapturingExporter::default());
        let mut fanout = EventFanOut::new();
        fanout.register(
            SinkFilter {
                sink: SinkKind::Security,
                min_severity: EventSeverity::Info,
                categories: vec![],
                sample_every: 1,
            },
            exporter.clone(),
        );

        let summary = runtime.process_batch(10, &fanout)?;
        assert_eq!(summary.drained, 2);
        assert_eq!(summary.kept, 1);
        assert_eq!(summary.sampled_out, 1);

        let captured = exporter.events.lock().map_err(|_| "poisoned")?;
        assert_eq!(captured.len(), 1);
        assert_eq!(captured[0].event_id.as_str(), "crit-1");

        for sample in [10u64, 20, 30, 40, 100] {
            runtime.record_latency_us(sample);
        }
        let pct = runtime
            .latency_percentiles()
            .ok_or("expected latency percentiles")?;
        assert_eq!(pct.sample_count, 5);
        assert!(pct.p99_us >= pct.p95_us);
        Ok(())
    }
}
