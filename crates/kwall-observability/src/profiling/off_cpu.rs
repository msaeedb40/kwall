use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OffCpuSample {
    pub pid: u32,
    pub blocked_ns: u64,
}
