use crate::handlers::{
    create_item, delete_item, get_item, healthz, list_items, metrics, module_response, update_item,
    ApiState,
};
use crate::middleware::{cors_middleware, role_from_request};
use crate::openapi::REST_ENDPOINTS;
use axum::extract::{Path, Request, State};
use axum::middleware;
use axum::response::Response;
use axum::routing::{delete, get, post, put};
use axum::{Json, Router};

async fn create_with_role(state: State<ApiState>, path: Path<String>, req: Request) -> Response {
    let role = role_from_request(&req);
    let Ok(body) = axum::body::to_bytes(req.into_body(), 1024 * 64).await else {
        return axum::http::StatusCode::BAD_REQUEST.into_response();
    };
    let Ok(payload) = serde_json::from_slice(&body) else {
        return axum::http::StatusCode::UNPROCESSABLE_ENTITY.into_response();
    };
    create_item(state, path, role, Json(payload)).await
}

async fn update_with_role(
    state: State<ApiState>,
    path: Path<(String, String)>,
    req: Request,
) -> Response {
    let role = role_from_request(&req);
    let Ok(body) = axum::body::to_bytes(req.into_body(), 1024 * 64).await else {
        return axum::http::StatusCode::BAD_REQUEST.into_response();
    };
    let Ok(payload) = serde_json::from_slice(&body) else {
        return axum::http::StatusCode::UNPROCESSABLE_ENTITY.into_response();
    };
    update_item(state, path, role, Json(payload)).await
}

async fn delete_with_role(
    state: State<ApiState>,
    path: Path<(String, String)>,
    req: Request,
) -> Response {
    let role = role_from_request(&req);
    delete_item(state, path, role).await
}

use axum::response::IntoResponse;

/// Build the `kwall-api` Axum router with strict CORS middleware, Prometheus `/metrics`,
/// all 16 `/api/v1/*` status routes, and RBAC-gated CRUD routes at `/api/v1/{module}/items`.
pub fn build_router() -> Router {
    let state = ApiState::new();
    let mut router = Router::new()
        .route("/healthz", get(healthz))
        .route("/metrics", get(metrics))
        .route("/api/v1/{module}/items", get(list_items))
        .route("/api/v1/{module}/items", post(create_with_role))
        .route("/api/v1/{module}/items/{id}", get(get_item))
        .route("/api/v1/{module}/items/{id}", put(update_with_role))
        .route("/api/v1/{module}/items/{id}", delete(delete_with_role));

    for &path in REST_ENDPOINTS {
        let name = path.trim_start_matches("/api/v1/");
        router = router.route(path, get(move || async move { module_response(name) }));
    }

    router
        .with_state(state)
        .layer(middleware::from_fn(cors_middleware))
}
