use crate::handlers::{healthz, metrics, module_response};
use crate::openapi::REST_ENDPOINTS;
use axum::routing::get;
use axum::Router;

/// Build the `kwall-api` Axum router exposing health, Prometheus `/metrics`,
/// and all 16 versioned `/api/v1/*` module routes.
pub fn build_router() -> Router {
    let mut router = Router::new()
        .route("/healthz", get(healthz))
        .route("/metrics", get(metrics));

    for &path in REST_ENDPOINTS {
        let name = path.trim_start_matches("/api/v1/");
        router = router.route(path, get(move || async move { module_response(name) }));
    }

    router
}
