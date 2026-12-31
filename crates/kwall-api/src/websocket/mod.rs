//! WebSocket streaming endpoint definitions for `kwall-secobs`.

pub const WS_ENDPOINTS: &[&str] = &[
    "/ws/v1/security",
    "/ws/v1/network",
    "/ws/v1/flows",
    "/ws/v1/metrics",
    "/ws/v1/logs",
    "/ws/v1/events",
    "/ws/v1/threats",
    "/ws/v1/xdr",
    "/ws/v1/agents",
];
