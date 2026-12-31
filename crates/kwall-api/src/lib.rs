//! kWALL Rust/Axum REST & WebSocket API gateway layer.
//!
//! Uses RBAC-only authorization (no ABAC) and explicit fixed-width integers.

pub mod auth;
pub mod dto;
pub mod handlers;
pub mod middleware;
pub mod openapi;
pub mod routes;
pub mod websocket;

#[cfg(test)]
mod tests {
    use super::*;
    use kwall_common::{Permission, Role};

    #[test]
    fn exposes_all_16_rest_and_9_ws_endpoints() {
        assert_eq!(openapi::REST_ENDPOINTS.len(), 16);
        assert_eq!(websocket::WS_ENDPOINTS.len(), 9);
    }

    #[test]
    fn rbac_guard_checks_permissions() {
        assert!(auth::check_permission(
            Role::Viewer,
            Permission::ReadTelemetry
        ));
        assert!(!auth::check_permission(
            Role::Viewer,
            Permission::ExecuteResponse
        ));
    }

    #[test]
    fn router_constructs_cleanly() {
        let _router = routes::build_router();
    }

    #[test]
    fn cors_allows_explicit_origins_only() {
        assert!(middleware::is_allowed_origin("http://localhost:4200"));
        assert!(middleware::is_allowed_origin("https://app.kwall.io"));
        assert!(!middleware::is_allowed_origin("*"));
        assert!(!middleware::is_allowed_origin("https://evil.example"));
    }
}
