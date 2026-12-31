//! RBAC-only authorization helpers for `kwall-api` (no ABAC).

use kwall_common::{Permission, Role};

pub const fn check_permission(role: Role, permission: Permission) -> bool {
    role.allows(permission)
}
