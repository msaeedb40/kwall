use kwall_core::EventSeverity;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecurityLog {
    pub severity: EventSeverity,
    pub message: String,
    pub timestamp_ns: u64,
}
