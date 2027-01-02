//! Canonical list of REST API routes and OpenAPI summary mirrored in `docs/api/openapi.yaml`.

use crate::websocket::WS_ENDPOINTS;
use serde::Serialize;

pub const REST_ENDPOINTS: &[&str] = &[
    "/api/v1/dashboard",
    "/api/v1/security",
    "/api/v1/network",
    "/api/v1/firewall",
    "/api/v1/threats",
    "/api/v1/runtime",
    "/api/v1/flows",
    "/api/v1/observability",
    "/api/v1/metrics",
    "/api/v1/logs",
    "/api/v1/events",
    "/api/v1/kubernetes",
    "/api/v1/xdr",
    "/api/v1/incidents",
    "/api/v1/threat-intel",
    "/api/v1/soar",
];

#[derive(Debug, Clone, Serialize)]
pub struct OpenApiInfo {
    pub title: &'static str,
    pub version: &'static str,
    pub rest_endpoints: &'static [&'static str],
    pub ws_endpoints: &'static [&'static str],
}

pub fn openapi_summary() -> OpenApiInfo {
    OpenApiInfo {
        title: "kWALL API",
        version: "1.0.0",
        rest_endpoints: REST_ENDPOINTS,
        ws_endpoints: WS_ENDPOINTS,
    }
}
