use serde::{Deserialize, Serialize};

/// Component health report exposed via `/healthz` and dashboards.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HealthStatus {
    pub component: String,
    pub healthy: bool,
    pub detail: String,
}
