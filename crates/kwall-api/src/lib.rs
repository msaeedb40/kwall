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
    use axum::extract::{Path, State};
    use axum::http::{HeaderMap, HeaderValue, StatusCode};
    use axum::Json;
    use kwall_common::{Permission, Role};
    use kwall_observability::metrics::{
        cpu::CpuMetrics, disk::DiskMetrics, kernel::KernelMetrics, memory::MemoryMetrics,
        network::NetworkMetrics, HostMetricsSnapshot,
    };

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
    fn header_authenticator_defaults_to_viewer() {
        let state = handlers::ApiState::new();
        let empty = HeaderMap::new();
        assert_eq!(state.authenticate_headers(&empty), Role::Viewer);

        let mut admin_headers = HeaderMap::new();
        admin_headers.insert(auth::ROLE_HEADER, HeaderValue::from_static("admin"));
        assert_eq!(state.authenticate_headers(&admin_headers), Role::Admin);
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

    #[test]
    fn broadcaster_validates_streams_and_delivers_frames() {
        let hub = websocket::EventBroadcaster::new();
        assert!(websocket::EventBroadcaster::is_valid_stream("events"));
        assert!(!websocket::EventBroadcaster::is_valid_stream("unknown"));

        let mut rx = match hub.subscribe("events") {
            Some(r) => r,
            None => return,
        };
        let delivered = hub.publish("events", serde_json::json!({ "kind": "test" }));
        assert_eq!(delivered, 1);

        let msg = rx.try_recv().ok();
        assert!(msg.is_some());
        if let Some(raw) = msg {
            assert!(raw.contains("\"stream\":\"events\""));
            assert!(raw.contains("\"kind\":\"test\""));
        }
    }

    #[tokio::test]
    async fn metrics_include_live_counters_and_host_snapshot() {
        let state = handlers::ApiState::new();
        state.record_request(false);
        state.record_request(true);
        state.set_host_metrics(HostMetricsSnapshot {
            cpu: CpuMetrics {
                utilization_pct: 37,
                system_pct: 5,
            },
            memory: MemoryMetrics {
                used_bytes: 2048,
                total_bytes: 8192,
            },
            network: NetworkMetrics {
                rx_packets: 200,
                tx_packets: 180,
                drops: 3,
                tcp_retransmissions: 1,
            },
            disk: DiskMetrics {
                read_bytes: 1024,
                write_bytes: 512,
            },
            kernel: KernelMetrics {
                event_rate_per_sec: 900,
                ebpf_prog_runs: 12_345,
            },
        });

        let body = handlers::metrics(State(state)).await;
        assert!(body.contains("kwall_api_requests_total 2"));
        assert!(body.contains("kwall_api_errors_total 1"));
        assert!(body.contains("kwall_ws_active_connections 0"));
        assert!(body.contains("kwall_cpu_utilization_pct 37"));
    }

    #[tokio::test]
    async fn crud_records_audit_entries_for_denied_and_allowed_calls() {
        let state = handlers::ApiState::new();
        let mut rx = match state.broadcaster().subscribe("events") {
            Some(r) => r,
            None => return,
        };

        let denied = handlers::create_item(
            State(state.clone()),
            Path("firewall".to_owned()),
            Role::Viewer,
            Json(dto::CreateResourceRequest {
                name: "blocked".to_owned(),
                enabled: true,
            }),
        )
        .await;
        assert_eq!(denied.status(), StatusCode::FORBIDDEN);

        let created = handlers::create_item(
            State(state.clone()),
            Path("firewall".to_owned()),
            Role::Admin,
            Json(dto::CreateResourceRequest {
                name: "allow-https".to_owned(),
                enabled: true,
            }),
        )
        .await;
        assert_eq!(created.status(), StatusCode::CREATED);

        let audits = state.store().list_audit().unwrap_or_default();
        assert_eq!(audits.len(), 2);
        assert!(!audits[0].allowed);
        assert!(audits[1].allowed);

        let published = rx.try_recv().ok();
        assert!(published.is_some());
    }
}
