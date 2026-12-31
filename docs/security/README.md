# Security Architecture

kWALL is designed so that security is **on by default** and layered across every boundary: who can call the API, how browsers interact with it, what code runs inside the Linux kernel, how Rust services are compiled, and how containers communicate on the network.

---

## 1. Roles and Permissions (RBAC Only)

kWALL uses **Role-Based Access Control (RBAC)** exclusively. Attribute-Based Access Control (ABAC) is intentionally not used, keeping permission rules simple, predictable, and easy to audit.

There are four roles, ordered from least to most privileged:

- **Viewer** — can only read operational telemetry.
- **Analyst** — can inspect telemetry and security events, and manage incidents during triage.
- **Operator** — can do everything an Analyst can, plus change policies and execute response actions.
- **Admin** — has full access, including cluster-level management.

| Permission | Viewer | Analyst | Operator | Admin |
|---|:---:|:---:|:---:|:---:|
| Read telemetry (`read_telemetry`) | Yes | Yes | Yes | Yes |
| Read security events (`read_security_events`) | — | Yes | Yes | Yes |
| Manage incidents (`manage_incidents`) | — | Yes | Yes | Yes |
| Manage policies (`manage_policies`) | — | — | Yes | Yes |
| Execute response actions (`execute_response`) | — | — | Yes | Yes |
| Manage cluster (`manage_cluster`) | — | — | — | Yes |

### Fail-Closed Behavior
- If a request arrives without the `X-Kwall-Role` header—or with an unrecognized value—`kwall-api` automatically treats the caller as a **Viewer** (least privilege).
- Configuration validation (`KwallConfig::validate()`) refuses to start if RBAC is turned off (`rbac.enabled = false`).
- Authorization checks live in `crates/kwall-common/src/lib.rs` and `crates/kwall-api/src/auth/mod.rs`, and the same four-role constraint is enforced in PostgreSQL (`kwall-db/001_schema.sql`).
- Every authorization decision can be recorded in the `kwall_audit_records` table for audit review.

---

## 2. Browser, CSRF, and Request Protection

To protect operators using the Angular web dashboard (`kwall-secobs`), both the frontend and API enforce strict browser boundaries:

- **CSRF / XSRF protection:** `kwall-api` accepts the `X-XSRF-TOKEN` header for credentialed browser requests.
- **No `localStorage`:** Sensitive state and tokens are never written to `localStorage`. Our CI pipeline scans `kwall-secobs/src/` and fails the build if `localStorage` appears anywhere.
- **Strict TypeScript:** CI also fails if explicit `any` types are used in `kwall-secobs/src/`.
- **Bounded request sizes:** Create and update (`POST` / `PUT`) API requests are capped at **64 KiB** (`65,536` bytes) to prevent oversized payload abuse.

---

## 3. Strict CORS Allowlist

Cross-Origin Resource Sharing (CORS) in `crates/kwall-api/src/middleware/mod.rs` only trusts explicitly listed origins:

- `http://localhost:4200` (local Angular development server)
- `https://app.kwall.io` (production dashboard)

Because credentialed requests are enabled (`Access-Control-Allow-Credentials: true`), wildcard origins (`*`) are **never** allowed. Responses also include `Vary: Origin` so caches do not mix responses across origins.

| CORS Setting | Value |
|---|---|
| Allowed methods | `GET`, `POST`, `PUT`, `PATCH`, `DELETE`, `OPTIONS` |
| Allowed headers | `Content-Type`, `Authorization`, `X-XSRF-TOKEN`, `X-Request-Id`, `X-Kwall-Role` |
| Exposed headers | `X-Request-Id` |

---

## 4. eBPF Safety and the Kernel Verifier

In Linux, the **kernel eBPF verifier** is the ultimate authority that guarantees an eBPF program cannot crash the kernel or read invalid memory. kWALL never tries to replace or bypass it.

Instead, `kwall-ebpf-verifier` runs safe, non-privileged **preflight checks** before anything is attached (`cargo run -p kwall-cli -- preflight`):

- Reads the kernel version from `/proc/sys/kernel/osrelease` and checks it against:
  - Minimum for BPF Ring Buffer: **Linux 5.8**
  - Recommended LTS baseline: **Linux 5.15**
- Checks for kernel BTF type information at `/sys/kernel/btf/vmlinux`. If BTF is missing, kWALL recommends falling back from `fentry`/`fexit` to traditional kprobes and tracepoints.
- Checks `/sys/kernel/security/lsm` to see whether BPF LSM is enabled.

When events arrive in user space, `kwall-ebpf-events` decodes every ring-buffer frame using safe Rust (no `unsafe`), validating header length, `EVENT_ABI_VERSION`, and payload length bounds before passing data onward.

---

## 5. Rust Safety and Secure Defaults

- **No `unsafe` code in user space:** Both the root `Cargo.toml` and `kwall-operator/Cargo.toml` set `unsafe_code = "forbid"`. Only the `#![no_std]` kernel crate (`crates/kwall-ebpf`) uses `unsafe`, and only where Aya requires it for kernel map pointers.
- **No silent crashes:** Clippy warns on `unwrap_used`, `expect_used`, `panic`, `todo`, and `unimplemented`, and CI treats every warning as an error (`-D warnings`).
- **Safe-by-default runtime settings (`kwall-config`):**
  - Enforcement starts in **`audit` mode**, so kWALL observes before it blocks.
  - **`automatic_blocking` is `false`**, meaning automated blocking requires explicit opt-in.
  - **`fail_safe_kernel_enforcement` is `true`**, so temporary user-space issues do not stall kernel fast-path enforcement.
  - **`prioritize_security_events` is `true`**, so under heavy load the bounded queue (`16,384` events) drops lower-priority telemetry first.

---

## 6. Container and Network Hardening

All Docker images in `deployments/docker/` use **multi-stage builds** so compilers and build tools never ship in production images. Services that do not need kernel privileges run as **non-root users**.

| Service | Dockerfile | Runtime User | Exposed Ports | Notes |
|---|---|---|---|---|
| `kwall-api` | `Dockerfile.api` | UID `65532` (`kwall`) | `8080`, `9090` | Non-root Debian Bookworm slim |
| `kwall-server` | `Dockerfile.server` | UID `65532` (`kwall`) | — | Non-root Debian Bookworm slim |
| `kwall-operator` | `Dockerfile.operator` | UID `65532` (`kwall`) | — | Non-root Debian Bookworm slim |
| `kwall-agent` | `Dockerfile.agent` | Configured via k8s `securityContext` | — | Needs `CAP_BPF`, `CAP_NET_ADMIN`, `CAP_PERFMON`, `CAP_SYS_RESOURCE` |
| `kwall-db` | `Dockerfile.db` | `postgres` | `5432` | PostgreSQL 17 Alpine with `pg_isready` health check |
| `kwall-otel` | `Dockerfile.otel` | `10001:10001` | `4317`, `4318`, `8889`, `13133` | OpenTelemetry Collector Contrib `0.119.0` |
| `kwall-prometheus` | `Dockerfile.prometheuse` | `65534:65534` | `9090` | Prometheus `v3.2.1` with `/-/healthy` health check |

In Kubernetes, traffic is locked down with:
- **Envoy Gateway API** (`infrastructure/gateway/envoy-gateway/`) providing TLS (`backend-tls-policy.yaml`, `tls/cluster-issuer.yaml`), client traffic rules, and security policies.
- **Least-privilege NetworkPolicies** (`infrastructure/gateway/network-policies/default-deny.yaml` and `allow-kwall-traffic.yaml`) that deny traffic by default and only allow required flows.

---

## Related Reading
- [API Guide](../api/README.md) — request headers, CORS behavior, and example calls
- [Deployment Guide](../deployment/README.md) — running these containers and manifests
- [Core Architectural Invariants](../architecture/0001-core-invariants.md) — the design rules behind these safeguards
