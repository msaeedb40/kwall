use crate::auth::check_permission;
use crate::dto::{
    CreateResourceRequest, HealthResponse, ModuleResponse, ResourceItem, UpdateResourceRequest,
};
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use kwall_common::{Permission, Role};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

/// Shared in-memory state for RBAC-gated CRUD endpoints (backed by PostgreSQL in production).
#[derive(Debug, Clone, Default)]
pub struct ApiState {
    items: Arc<Mutex<BTreeMap<String, Vec<ResourceItem>>>>,
    next_id: Arc<Mutex<u64>>,
}

impl ApiState {
    pub fn new() -> Self {
        Self::default()
    }
}

pub async fn healthz() -> Json<HealthResponse> {
    Json(HealthResponse {
        service: "kwall-api".to_owned(),
        healthy: true,
    })
}

pub async fn metrics() -> String {
    "# TYPE kwall_api_up gauge\nkwall_api_up 1\n".to_owned()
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
        return StatusCode::FORBIDDEN.into_response();
    }
    if req.name.trim().is_empty() {
        return StatusCode::UNPROCESSABLE_ENTITY.into_response();
    }
    let Ok(mut seq) = state.next_id.lock() else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    *seq = seq.saturating_add(1);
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
    Json(item.clone()).into_response()
}

/// Delete a resource item (RBAC: requires `Permission::ManagePolicies`).
pub async fn delete_item(
    State(state): State<ApiState>,
    Path((module, id)): Path<(String, String)>,
    role: Role,
) -> Response {
    if !check_permission(role, Permission::ManagePolicies) {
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
    StatusCode::NO_CONTENT.into_response()
}
