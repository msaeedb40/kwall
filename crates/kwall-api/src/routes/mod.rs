use crate::handlers::{
    create_item, delete_item, get_item, healthz, list_items, metrics, module_response,
    openapi_json, update_item, ApiState,
};
use crate::middleware::{cors_middleware, request_id_middleware, xsrf_middleware};
use crate::openapi::REST_ENDPOINTS;
use crate::websocket::ws_upgrade_handler;
use axum::extract::{Path, Request, State};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post, put};
use axum::{Json, Router};

async fn create_with_role(state: State<ApiState>, path: Path<String>, req: Request) -> Response {
    let role = state.authenticate_headers(req.headers());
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
    let role = state.authenticate_headers(req.headers());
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
    let role = state.authenticate_headers(req.headers());
    delete_item(state, path, role).await
}

async fn metrics_middleware(State(state): State<ApiState>, req: Request, next: Next) -> Response {
    let resp = next.run(req).await;
    let is_error = resp.status().is_client_error() || resp.status().is_server_error();
    state.record_request(is_error);
    resp
}

/// Build the `kwall-api` Axum router with default state.
pub fn build_router() -> Router {
    build_router_with_state(ApiState::new())
}

/// Build the `kwall-api` Axum router with caller-supplied [`ApiState`]:
/// strict CORS, X-Request-Id, XSRF cookie guard, live Prometheus `/metrics`,
/// `/api/v1/openapi.json`, all 16 `/api/v1/*` status routes, RBAC-gated CRUD routes,
/// and all 9 `/ws/v1/{stream}` WebSocket upgrade routes.
pub fn build_router_with_state(state: ApiState) -> Router {
    let mut router = Router::new()
        .route("/healthz", get(healthz))
        .route("/metrics", get(metrics))
        .route("/api/v1/openapi.json", get(openapi_json))
        .route("/ws/v1/{stream}", get(ws_upgrade_handler))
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
        .layer(middleware::from_fn_with_state(
            state.clone(),
            metrics_middleware,
        ))
        .layer(middleware::from_fn(xsrf_middleware))
        .layer(middleware::from_fn(request_id_middleware))
        .layer(middleware::from_fn(cors_middleware))
        .with_state(state)
}
