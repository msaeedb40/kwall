//! Middleware: strict CORS allowlist (with credentials), X-Request-Id propagation,
//! XSRF header constants, and RBAC header parsing.

use crate::auth::parse_role;
use axum::extract::Request;
use axum::http::header::{
    ACCESS_CONTROL_ALLOW_CREDENTIALS, ACCESS_CONTROL_ALLOW_HEADERS, ACCESS_CONTROL_ALLOW_METHODS,
    ACCESS_CONTROL_ALLOW_ORIGIN, ACCESS_CONTROL_EXPOSE_HEADERS, ORIGIN, VARY,
};
use axum::http::{HeaderValue, Method, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use kwall_common::Role;
use std::sync::atomic::{AtomicU64, Ordering};

pub const ROLE_HEADER: &str = "x-kwall-role";
pub const XSRF_HEADER: &str = "x-xsrf-token";
pub const REQUEST_ID_HEADER: &str = "x-request-id";

/// Explicit CORS origin allowlist — never use `*` when `allow_credentials` is true.
pub const ALLOWED_ORIGINS: &[&str] = &["http://localhost:4200", "https://app.kwall.io"];

static REQUEST_SEQ: AtomicU64 = AtomicU64::new(0);

pub fn is_allowed_origin(origin: &str) -> bool {
    ALLOWED_ORIGINS.contains(&origin)
}

/// Parse the RBAC role from the request header (defaults to `Viewer` least privilege).
pub fn role_from_request(req: &Request) -> Role {
    let raw = req
        .headers()
        .get(ROLE_HEADER)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("viewer");
    parse_role(raw)
}

/// Ensure every request and response carries an `X-Request-Id` header.
pub async fn request_id_middleware(mut req: Request, next: Next) -> Response {
    let existing = req
        .headers()
        .get(REQUEST_ID_HEADER)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let request_id = existing.unwrap_or_else(|| {
        let id = REQUEST_SEQ
            .fetch_add(1, Ordering::Relaxed)
            .saturating_add(1);
        format!("kwall-req-{id}")
    });
    if let Ok(header_val) = HeaderValue::from_str(&request_id) {
        req.headers_mut().insert(REQUEST_ID_HEADER, header_val);
    }
    let mut resp = next.run(req).await;
    if let Ok(header_val) = HeaderValue::from_str(&request_id) {
        resp.headers_mut().insert(REQUEST_ID_HEADER, header_val);
    }
    resp
}

/// Enforce `X-XSRF-TOKEN` on state-mutating requests when a browser `Cookie` header is present.
pub async fn xsrf_middleware(req: Request, next: Next) -> Response {
    let is_mutating = matches!(
        *req.method(),
        Method::POST | Method::PUT | Method::PATCH | Method::DELETE
    );
    let has_cookie = req.headers().contains_key(axum::http::header::COOKIE);
    if is_mutating && has_cookie {
        let valid_xsrf = req
            .headers()
            .get(XSRF_HEADER)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| !v.trim().is_empty());
        if !valid_xsrf {
            return StatusCode::FORBIDDEN.into_response();
        }
    }
    next.run(req).await
}

/// Strict CORS middleware supporting preflight `OPTIONS` and cookie/XSRF credentialed requests.
pub async fn cors_middleware(req: Request, next: Next) -> Response {
    let origin = req
        .headers()
        .get(ORIGIN)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);

    let allowed = origin.as_deref().filter(|o| is_allowed_origin(o));

    if req.method() == Method::OPTIONS {
        let mut resp = StatusCode::NO_CONTENT.into_response();
        if let Some(o) = allowed {
            attach_cors_headers(&mut resp, o);
        }
        return resp;
    }

    let mut resp = next.run(req).await;
    if let Some(o) = allowed {
        attach_cors_headers(&mut resp, o);
    }
    resp
}

fn attach_cors_headers(resp: &mut Response, origin: &str) {
    let headers = resp.headers_mut();
    if let Ok(val) = HeaderValue::from_str(origin) {
        headers.insert(ACCESS_CONTROL_ALLOW_ORIGIN, val);
    }
    headers.insert(VARY, HeaderValue::from_static("Origin"));
    headers.insert(
        ACCESS_CONTROL_ALLOW_CREDENTIALS,
        HeaderValue::from_static("true"),
    );
    headers.insert(
        ACCESS_CONTROL_ALLOW_METHODS,
        HeaderValue::from_static("GET, POST, PUT, PATCH, DELETE, OPTIONS"),
    );
    headers.insert(
        ACCESS_CONTROL_ALLOW_HEADERS,
        HeaderValue::from_static(
            "Content-Type, Authorization, X-XSRF-TOKEN, X-Request-Id, X-Kwall-Role",
        ),
    );
    headers.insert(
        ACCESS_CONTROL_EXPOSE_HEADERS,
        HeaderValue::from_static("X-Request-Id"),
    );
}
