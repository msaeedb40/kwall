//! RBAC-only authorization helpers and pluggable authenticator trait for `kwall-api` (no ABAC).

use axum::http::HeaderMap;
use kwall_common::{Permission, Role};

pub const ROLE_HEADER: &str = "x-kwall-role";

pub const fn check_permission(role: Role, permission: Permission) -> bool {
    role.allows(permission)
}

/// Pluggable authentication boundary (e.g., JWT/OIDC verifier in production).
/// Implementations resolve a caller's RBAC [`Role`] only — never ABAC attributes.
pub trait TokenAuthenticator: Send + Sync {
    fn authenticate(&self, headers: &HeaderMap) -> Option<Role>;
}

/// Development/default authenticator that parses `X-Kwall-Role` and falls back to
/// least-privilege [`Role::Viewer`].
#[derive(Debug, Default, Clone, Copy)]
pub struct HeaderRoleAuthenticator;

impl TokenAuthenticator for HeaderRoleAuthenticator {
    fn authenticate(&self, headers: &HeaderMap) -> Option<Role> {
        let raw = headers.get(ROLE_HEADER).and_then(|v| v.to_str().ok())?;
        Some(parse_role(raw))
    }
}

/// Parse an RBAC role string, defaulting to least-privilege [`Role::Viewer`].
pub fn parse_role(raw: &str) -> Role {
    match raw.to_ascii_lowercase().as_str() {
        "admin" => Role::Admin,
        "operator" => Role::Operator,
        "analyst" => Role::Analyst,
        _ => Role::Viewer,
    }
}
