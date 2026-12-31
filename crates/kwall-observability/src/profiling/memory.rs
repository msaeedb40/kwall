use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemoryAllocSample {
    pub pid: u32,
    pub allocated_bytes: u64,
}
