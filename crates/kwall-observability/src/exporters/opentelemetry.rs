use crate::tracing::distributed::TraceSpan;
use serde::{Deserialize, Serialize};

/// OTLP-compatible export batch envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OtlpSpanBatch {
    pub endpoint: String,
    pub spans: Vec<TraceSpan>,
}
