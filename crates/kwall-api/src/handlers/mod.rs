use crate::dto::{HealthResponse, ModuleResponse};
use axum::Json;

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
