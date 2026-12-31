use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CpuProfileSample {
    pub pid: u32,
    pub stack_id: u32,
    pub samples: u64,
}
