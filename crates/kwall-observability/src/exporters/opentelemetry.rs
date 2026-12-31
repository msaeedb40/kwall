use crate::tracing::distributed::TraceSpan;
use serde::{Deserialize, Serialize};

/// OpenTelemetry OTLP exporter configuration (fixed-width integers only).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OtlpConfig {
    pub service_name: String,
    pub endpoint: String,
    pub batch_size: u32,
    pub timeout_ms: u64,
}

impl Default for OtlpConfig {
    fn default() -> Self {
        Self {
            service_name: "kwall".to_owned(),
            endpoint: "http://127.0.0.1:4318".to_owned(),
            batch_size: 512,
            timeout_ms: 5_000,
        }
    }
}

/// OTLP-compatible export batch envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OtlpSpanBatch {
    pub service_name: String,
    pub endpoint: String,
    pub spans: Vec<TraceSpan>,
}

impl OtlpSpanBatch {
    /// Build a bounded OTLP span batch using the provided configuration.
    pub fn from_config(config: &OtlpConfig, spans: Vec<TraceSpan>) -> Self {
        let limit = usize::try_from(config.batch_size).unwrap_or(512);
        let bounded = spans.into_iter().take(limit).collect();
        Self {
            service_name: config.service_name.clone(),
            endpoint: config.endpoint.clone(),
            spans: bounded,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounds_otlp_batch_to_configured_size() {
        let cfg = OtlpConfig {
            batch_size: 1,
            ..OtlpConfig::default()
        };
        let span = TraceSpan {
            trace_id: "t1".to_owned(),
            span_id: "s1".to_owned(),
            service: "kwall-api".to_owned(),
            operation: "GET /healthz".to_owned(),
            duration_us: 250,
            error: false,
        };
        let batch = OtlpSpanBatch::from_config(&cfg, vec![span.clone(), span]);
        assert_eq!(batch.spans.len(), 1);
        assert_eq!(batch.endpoint, "http://127.0.0.1:4318");
    }
}
