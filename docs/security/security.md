# Security Architecture

kWALL is designed so that security is **on by default** and layered across every boundary: API authorization, browser protections, the Linux kernel eBPF verifier, Rust compilation, CI secret/dependency scanning, and container networks.

---

## 1. Roles and Permissions (RBAC Only)

kWALL uses **Role-Based Access Control (RBAC)** exclusively. Attribute-Based Access Control (ABAC) is intentionally excluded to keep permission rules simple, predictable, and easy to audit.

- **Viewer** — read operational telemetry only.
- **Analyst** — telemetry, security events, and incident triage.
- **Operator** — everything an Analyst can do, plus manage policies and execute response actions.
- **Admin** — full access, including cluster management.

| Permission | Viewer | Analyst | Operator | Admin |
|---|:---:|:---:|:---:|:---:|
| Read telemetry (`read_telemetry`) | Yes | Yes | Yes | Yes |
| Read security events (`read_security_events`) | — | Yes | Yes | Yes |
| Manage incidents (`manage_incidents`) | — | Yes | Yes | Yes |
| Manage policies (`manage_policies`) | — | — | Yes | Yes |
| Execute response actions (`execute_response`) | — | — | Yes | Yes |
| Manage cluster (`manage_cluster`) | — | — | — | Yes |

### Fail-Closed Behavior
- Missing or unrecognized `X-Kwall-Role` headers default to **`viewer`** (least privilege) via the pluggable RBAC-only `TokenAuthenticator` trait (`HeaderRoleAuthenticator` default).
- In `kwall-secobs`, `roleInterceptor` attaches `X-Kwall-Role` and fails closed to `viewer`.
- `KwallConfig::validate()` refuses to start when `rbac.enabled = false`.
- The four-role constraint is mirrored in PostgreSQL (`kwall-db/001_schema.sql`), and allowed/denied API decisions are recorded via `OperationalStore::append_audit` (`kwall_audit_records`).

---

## 2. Browser, CSRF, and Request Protection

- **CSRF / XSRF protection:** `xsrf_middleware` enforces `X-XSRF-TOKEN` on mutating requests (`POST`, `PUT`, `PATCH`, `DELETE`) whenever a `Cookie` header is present.
- **Request correlation:** `request_id_middleware` generates or propagates `X-Request-Id` on every request and response.
- **No `localStorage`:** Sensitive state and tokens are never stored in `localStorage`. CI fails if `localStorage` appears in `kwall-secobs/src/`.
- **Strict TypeScript:** CI fails if explicit `any` appears in `kwall-secobs/src/`.
- **Bounded request sizes:** CRUD mutation requests (`POST` / `PUT`) are capped at **64 KiB**.

---

## 3. Strict CORS Allowlist

Implemented in `crates/kwall-api/src/middleware/mod.rs`:

- Allowed origins: `http://localhost:4200` and `https://app.kwall.io`.
- Wildcard (`*`) is **never** permitted because `Access-Control-Allow-Credentials: true` is enabled.
- Responses include `Vary: Origin`.
- Allowed methods: `GET`, `POST`, `PUT`, `PATCH`, `DELETE`, `OPTIONS`.
- Allowed headers: `Content-Type`, `Authorization`, `X-XSRF-TOKEN`, `X-Request-Id`, `X-Kwall-Role`.
- Exposed headers: `X-Request-Id`.

---

## 4. eBPF Safety and the Kernel Verifier

The **Linux kernel eBPF verifier** is the authoritative security boundary. `kwall-ebpf-verifier` performs non-privileged **preflight checks** (`kwall-cli preflight`):
- Parses `/proc/sys/kernel/osrelease` against **Linux 5.8** (minimum for BPF Ring Buffer) and **Linux 5.15** (recommended LTS baseline).
- Checks `/sys/kernel/btf/vmlinux` and recommends falling back from `fentry`/`fexit` to kprobes/tracepoints when BTF is missing.
- Checks `/sys/kernel/security/lsm` for `bpf` LSM support.

User-space decoding in `kwall-ebpf-events` uses safe Rust (no `unsafe`) with explicit bounds and `EVENT_ABI_VERSION` validation.

---

## 5. Rust Safety, CI Security Gates & Allowlists

- Both root `Cargo.toml` and `kwall-operator/Cargo.toml` enforce `unsafe_code = "forbid"`. Only the `#![no_std]` kernel crate (`crates/kwall-ebpf`) uses `unsafe` for Aya kernel map pointers.
- Clippy warns on `unwrap_used`, `expect_used`, `panic`, `todo`, and `unimplemented` (`-D warnings` in CI).
- **Secret scanning ([.gitleaks.toml](../../.gitleaks.toml)):** `gitleaks/gitleaks-action@v2` scans full git history (`fetch-depth: 0`). The repo config allowlists only the historical synthetic test key fixture in commit `3bb6abfaf8e85c61366f890d6228992ba7bb8116` (`crates/kwall-selfprotect/src/secure_mem.rs:451`).
- **Dependency audit ([.cargo/audit.toml](../../.cargo/audit.toml)):** `rustsec/audit-check@v2` scans `Cargo.lock` and ignores only `RUSTSEC-2024-0449` (`unsafe-libyaml` unmaintained warning, transitive via `serde_yaml_ng`). `npm audit --audit-level=high` checks `kwall-secobs`.
- **Safe-by-default config (`kwall-config`):** `enforcement.mode = "audit"`, `automatic_blocking = false`, `fail_safe_kernel_enforcement = true`, `prioritize_security_events = true`, bounded queue `16,384`.

---

## 6. Container and Network Hardening

All Docker images in `deployments/docker/` use multi-stage builds and non-root runtime users where privileges are not required:

| Service | Dockerfile | Runtime User | Exposed Ports | Notes |
|---|---|---|---|---|
| `kwall-api` | `Dockerfile.api` | UID `65532` (`kwall`) | `8080`, `9090` | Non-root Debian Bookworm slim |
| `kwall-secobs` | `kwall-secobs/Dockerfile.app` | non-root nginx | `8080` | Multi-stage Angular static build served via hardened `nginx.conf` |
| `kwall-server` | `Dockerfile.server` | UID `65532` (`kwall`) | — | Non-root Debian Bookworm slim |
| `kwall-operator` | `Dockerfile.operator` | UID `65532` (`kwall`) | — | Non-root Debian Bookworm slim |
| `kwall-agent` | `Dockerfile.agent` | k8s `securityContext` | — | Needs `CAP_BPF`, `CAP_NET_ADMIN`, `CAP_PERFMON`, `CAP_SYS_RESOURCE` |
| `kwall-db` | `Dockerfile.db` | `postgres` | `5432` | PostgreSQL 17 Alpine with `pg_isready` health check |
| `kwall-otel` | `Dockerfile.otel` | `10001:10001` | `4317`, `4318`, `8889`, `13133` | OTel Collector Contrib `0.119.0` |
| `kwall-prometheus` | `Dockerfile.prometheuse` | `65534:65534` | `9090` | Prometheus `v3.2.1` with `/-/healthy` health check |

Kubernetes traffic is isolated with **Envoy Gateway API** (`infrastructure/gateway/envoy-gateway/`, TLS via `tls/cluster-issuer.yaml`) and least-privilege **NetworkPolicies** (`default-deny.yaml` and `allow-kwall-traffic.yaml`).

---

## Related Reading
- [GitHub Workflows & Branch Pipeline](../architecture/branch-pipeline.md)
- [API Guide](../api/api.md)
- [Deployment Guide](../deployment/deployment.md)
- [Core Architectural Invariants](../architecture/0001-core-invariants.md)
