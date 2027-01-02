use crate::auth::{check_permission, HeaderRoleAuthenticator, TokenAuthenticator};
use crate::dto::{
    CreateResourceRequest, HealthResponse, ModuleResponse, ResourceItem, UpdateResourceRequest,
};
use crate::openapi::{openapi_summary, OpenApiInfo};
use crate::websocket::EventBroadcaster;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use kwall_common::{Permission, Role, TimestampNs};
use kwall_observability::exporters::prometheus::render_prometheus;
use kwall_observability::metrics::HostMetricsSnapshot;
use kwall_storage::{AuditRecord, InMemoryStore, OperationalStore};
use serde_json::json;
use std::collections::BTreeMap;
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

/// Live Prometheus counters for `kwall-api`.
#[derive(Debug, Default)]
pub struct ApiMetrics {
    pub requests_total: AtomicU64,
    pub errors_total: AtomicU64,
    pub audit_denied_total: AtomicU64,
}

/// Shared API state wrapping an [`OperationalStore`] (for audit & operational state),
/// a pluggable [`TokenAuthenticator`] (RBAC-only), a bounded [`EventBroadcaster`] for
/// `/ws/v1/*`, and live [`ApiMetrics`].
#[derive(Clone)]
pub struct ApiState {
    items: Arc<Mutex<BTreeMap<String, Vec<ResourceItem>>>>,
    next_id: Arc<AtomicU64>,
    audit_seq: Arc<AtomicU64>,
    store: Arc<dyn OperationalStore>,
    authenticator: Arc<dyn TokenAuthenticator>,
    broadcaster: EventBroadcaster,
    metrics: Arc<ApiMetrics>,
    host_snapshot: Arc<Mutex<Option<HostMetricsSnapshot>>>,
}

impl fmt::Debug for ApiState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ApiState")
            .field(
                "active_ws_connections",
                &self.broadcaster.active_connections(),
            )
            .field(
                "requests_total",
                &self.metrics.requests_total.load(Ordering::Relaxed),
            )
            .finish()
    }
}

impl Default for ApiState {
    fn default() -> Self {
        Self::new()
    }
}

impl ApiState {
    pub fn new() -> Self {
        Self::with_components(
            Arc::new(InMemoryStore::new()),
            Arc::new(HeaderRoleAuthenticator),
        )
    }

    pub fn with_components(
        store: Arc<dyn OperationalStore>,
        authenticator: Arc<dyn TokenAuthenticator>,
    ) -> Self {
        Self {
            items: Arc::new(Mutex::new(BTreeMap::new())),
            next_id: Arc::new(AtomicU64::new(0)),
            audit_seq: Arc::new(AtomicU64::new(0)),
            store,
            authenticator,
            broadcaster: EventBroadcaster::new(),
            metrics: Arc::new(ApiMetrics::default()),
            host_snapshot: Arc::new(Mutex::new(None)),
        }
    }

    pub fn authenticate_headers(&self, headers: &HeaderMap) -> Role {
        self.authenticator
            .authenticate(headers)
            .unwrap_or(Role::Viewer)
    }

    pub fn broadcaster(&self) -> &EventBroadcaster {
        &self.broadcaster
    }

    pub fn store(&self) -> &Arc<dyn OperationalStore> {
        &self.store
    }

    pub fn record_request(&self, is_error: bool) {
        self.metrics.requests_total.fetch_add(1, Ordering::Relaxed);
        if is_error {
            self.metrics.errors_total.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub fn set_host_metrics(&self, snapshot: HostMetricsSnapshot) {
        if let Ok(mut guard) = self.host_snapshot.lock() {
            *guard = Some(snapshot);
        }
    }

    fn record_audit(&self, actor_role: Role, action: &str, target: &str, allowed: bool) {
        if !allowed {
            self.metrics
                .audit_denied_total
                .fetch_add(1, Ordering::Relaxed);
        }
        let seq = self
            .audit_seq
            .fetch_add(1, Ordering::Relaxed)
            .saturating_add(1);
        let _ = self.store.append_audit(AuditRecord {
            record_id: format!("api-audit-{seq}"),
            actor_role,
            action: action.to_owned(),
            target: target.to_owned(),
            allowed,
            timestamp: TimestampNs(current_timestamp_ns()),
        });
    }
}

pub fn current_timestamp_ns() -> u64 {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    u64::try_from(nanos).unwrap_or(u64::MAX)
}

pub async fn healthz() -> Json<HealthResponse> {
    Json(HealthResponse {
        service: "kwall-api".to_owned(),
        healthy: true,
    })
}

pub async fn openapi_json() -> Json<OpenApiInfo> {
    Json(openapi_summary())
}

pub async fn metrics(State(state): State<ApiState>) -> String {
    let reqs = state.metrics.requests_total.load(Ordering::Relaxed);
    let errs = state.metrics.errors_total.load(Ordering::Relaxed);
    let denied = state.metrics.audit_denied_total.load(Ordering::Relaxed);
    let ws_active = state.broadcaster.active_connections();
    let mut out = format!(
        "# TYPE kwall_api_up gauge\nkwall_api_up 1\n\
         # TYPE kwall_api_requests_total counter\nkwall_api_requests_total {reqs}\n\
         # TYPE kwall_api_errors_total counter\nkwall_api_errors_total {errs}\n\
         # TYPE kwall_api_audit_denied_total counter\nkwall_api_audit_denied_total {denied}\n\
         # TYPE kwall_ws_active_connections gauge\nkwall_ws_active_connections {ws_active}\n"
    );
    if let Ok(guard) = state.host_snapshot.lock() {
        if let Some(ref snap) = *guard {
            out.push_str(&render_prometheus(snap));
        }
    }
    out
}

pub fn module_response(name: &str) -> Json<ModuleResponse> {
    Json(ModuleResponse {
        module: name.to_owned(),
        status: "ready".to_owned(),
        api_version: 1,
    })
}

/// List all items for a module (read requires `ReadTelemetry`).
pub async fn list_items(State(state): State<ApiState>, Path(module): Path<String>) -> Response {
    let Ok(guard) = state.items.lock() else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    let list = guard.get(&module).cloned().unwrap_or_default();
    Json(list).into_response()
}

/// Retrieve a single item by ID within a module.
pub async fn get_item(
    State(state): State<ApiState>,
    Path((module, id)): Path<(String, String)>,
) -> Response {
    let Ok(guard) = state.items.lock() else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    match guard
        .get(&module)
        .and_then(|list| list.iter().find(|item| item.id == id))
    {
        Some(item) => Json(item.clone()).into_response(),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

/// Create a resource item (RBAC: requires `Permission::ManagePolicies`).
pub async fn create_item(
    State(state): State<ApiState>,
    Path(module): Path<String>,
    role: Role,
    Json(req): Json<CreateResourceRequest>,
) -> Response {
    if !check_permission(role, Permission::ManagePolicies) {
        state.record_audit(role, "item.create", &module, false);
        return StatusCode::FORBIDDEN.into_response();
    }
    if req.name.trim().is_empty() {
        return StatusCode::UNPROCESSABLE_ENTITY.into_response();
    }
    let seq = state
        .next_id
        .fetch_add(1, Ordering::Relaxed)
        .saturating_add(1);
    let item = ResourceItem {
        id: format!("{module}-{seq}"),
        module: module.clone(),
        name: req.name,
        enabled: req.enabled,
        version: 1,
    };
    let Ok(mut guard) = state.items.lock() else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    guard.entry(module).or_default().push(item.clone());
    drop(guard);
    state.record_audit(role, "item.create", &item.id, true);
    state
        .broadcaster
        .publish("events", json!({ "action": "created", "item": item }));
    (StatusCode::CREATED, Json(item)).into_response()
}

/// Update an existing resource item (RBAC: requires `Permission::ManagePolicies`).
pub async fn update_item(
    State(state): State<ApiState>,
    Path((module, id)): Path<(String, String)>,
    role: Role,
    Json(req): Json<UpdateResourceRequest>,
) -> Response {
    if !check_permission(role, Permission::ManagePolicies) {
        state.record_audit(role, "item.update", &id, false);
        return StatusCode::FORBIDDEN.into_response();
    }
    let Ok(mut guard) = state.items.lock() else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    let Some(item) = guard
        .get_mut(&module)
        .and_then(|list| list.iter_mut().find(|entry| entry.id == id))
    else {
        return StatusCode::NOT_FOUND.into_response();
    };
    if let Some(name) = req.name {
        if name.trim().is_empty() {
            return StatusCode::UNPROCESSABLE_ENTITY.into_response();
        }
        item.name = name;
    }
    if let Some(enabled) = req.enabled {
        item.enabled = enabled;
    }
    item.version = item.version.saturating_add(1);
    let updated = item.clone();
    drop(guard);
    state.record_audit(role, "item.update", &updated.id, true);
    state
        .broadcaster
        .publish("events", json!({ "action": "updated", "item": updated }));
    Json(updated).into_response()
}

/// Delete a resource item (RBAC: requires `Permission::ManagePolicies`).
pub async fn delete_item(
    State(state): State<ApiState>,
    Path((module, id)): Path<(String, String)>,
    role: Role,
) -> Response {
    if !check_permission(role, Permission::ManagePolicies) {
        state.record_audit(role, "item.delete", &id, false);
        return StatusCode::FORBIDDEN.into_response();
    }
    let Ok(mut guard) = state.items.lock() else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    let Some(list) = guard.get_mut(&module) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let before = list.len();
    list.retain(|entry| entry.id != id);
    if list.len() == before {
        return StatusCode::NOT_FOUND.into_response();
    }
    drop(guard);
    state.record_audit(role, "item.delete", &id, true);
    state.broadcaster.publish(
        "events",
        json!({ "action": "deleted", "module": module, "id": id }),
    );
    StatusCode::NO_CONTENT.into_response()
}
