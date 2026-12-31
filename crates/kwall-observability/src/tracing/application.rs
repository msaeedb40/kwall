use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApplicationTrace {
    pub binary: String,
    pub function: String,
    pub latency_us: u64,
}
