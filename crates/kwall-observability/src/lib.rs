//! Unified eBPF observability crate: metrics, tracing, profiling, logging,
//! collectors, exporters (Prometheus, OTLP, JSON), aggregation, sampling, and health.
//!
//! Uses explicit fixed-width integers (`u32`, `u64`) for all counters and timings.

pub mod aggregation;
pub mod collector;
pub mod exporters;
pub mod health;
pub mod logging;
pub mod metrics;
pub mod profiling;
pub mod sampling;
pub mod tracing;

#[cfg(test)]
mod tests {
    use super::*;
    use kwall_common::{EventId, HostId, TimestampNs};
    use kwall_core::{EventCategory, EventSeverity, UnifiedEvent};

    #[test]
    fn prometheus_exporter_formats_metrics() {
        let snap = metrics::HostMetricsSnapshot {
            cpu: metrics::cpu::CpuMetrics {
                utilization_pct: 42,
                system_pct: 7,
            },
            memory: metrics::memory::MemoryMetrics {
                used_bytes: 1024,
                total_bytes: 4096,
            },
            network: metrics::network::NetworkMetrics {
                rx_packets: 100,
                tx_packets: 95,
                drops: 2,
                tcp_retransmissions: 1,
            },
            disk: metrics::disk::DiskMetrics {
                read_bytes: 512,
                write_bytes: 256,
            },
            kernel: metrics::kernel::KernelMetrics {
                event_rate_per_sec: 1200,
                ebpf_prog_runs: 50_000,
            },
        };
        let out = exporters::prometheus::render_prometheus(&snap);
        assert!(out.contains("kwall_cpu_utilization_pct 42"));
        assert!(out.contains("kwall_network_drops_total 2"));
        assert!(out.contains("kwall_ebpf_prog_runs_total 50000"));
    }

    #[test]
    fn sampler_preserves_critical_and_samples_info() -> Result<(), kwall_common::CommonError> {
        let sampler = sampling::AdaptiveSampler { every_n: 4 };
        let crit = UnifiedEvent {
            schema_version: UnifiedEvent::CURRENT_SCHEMA_VERSION,
            event_id: EventId::new("c1")?,
            timestamp: TimestampNs::from_secs(1),
            host_id: HostId::new("h1")?,
            category: EventCategory::Threat,
            severity: EventSeverity::Critical,
            summary: "crit".to_owned(),
            process: None,
            container_id: None,
            kubernetes: None,
            flow_id: None,
            security_context: None,
            trace_context: None,
        };
        let mut info = crit.clone();
        info.severity = EventSeverity::Info;

        assert!(sampler.keep(&crit, 1));
        assert!(!sampler.keep(&info, 1));
        assert!(sampler.keep(&info, 4));
        Ok(())
    }

    #[test]
    fn json_exporter_outputs_valid_json() {
        let span = tracing::distributed::TraceSpan {
            trace_id: "t1".to_owned(),
            span_id: "s1".to_owned(),
            service: "kwall-api".to_owned(),
            operation: "GET /api/v1/dashboard".to_owned(),
            duration_us: 1500,
            error: false,
        };
        let json = exporters::json::to_json_string(&span);
        assert!(json.is_ok());
    }
}
