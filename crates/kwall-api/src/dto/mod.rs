//! Typed REST DTOs and WebSocket frame envelopes consumed by `kwall-secobs` (Angular).
//!
//! Uses explicit fixed-width integers only (`u16`, `u32`, `u64`).

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModuleResponse {
    pub module: String,
    pub status: String,
    pub api_version: u16,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HealthResponse {
    pub service: String,
    pub healthy: bool,
}

/// Generic mutable resource item exposed via RBAC-gated CRUD endpoints.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResourceItem {
    pub id: String,
    pub module: String,
    pub name: String,
    pub enabled: bool,
    pub version: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateResourceRequest {
    pub name: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateResourceRequest {
    pub name: Option<String>,
    pub enabled: Option<bool>,
}

/// Typed WebSocket frame envelope streamed over `/ws/v1/*`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WsFrame<T> {
    pub stream: String,
    pub event_id: String,
    pub timestamp_ns: u64,
    pub payload: T,
}

const fn default_true() -> bool {
    true
}
