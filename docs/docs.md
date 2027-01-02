# kWALL Documentation (`v1.0.0`)

Welcome to the **kWALL** documentation.

kWALL is a **Linux-native security and observability platform** written in Rust and powered by **eBPF**. It observes what happens inside the Linux kernel—network packets, flows, DNS queries, processes, files, and containers—and turns that signal into real-time firewalling, intrusion detection/prevention, **p95/p99** tail-latency observability, cross-domain XDR incidents, and automated SOAR response.

You can run kWALL on a single standalone Linux server (via `install.sh` or directly from source) or across a full Kubernetes cluster with an operator, dashboard, PostgreSQL 17 database, Envoy Gateway, OpenTelemetry Collector, and Prometheus.

---

## Where to Start

- **New to the project?** Read [Core Architectural Invariants](./architecture/0001-core-invariants.md) for the ground rules kWALL is built around, then browse [Crates, Operator & Dashboard Reference](./architecture/crates-and-operator.md) for a map of the codebase.
- **Working with the API or UI?** Start with the [API Guide](./api/api.md) and the machine-readable [OpenAPI 3.1.0 Specification](./api/openapi.yaml).
- **Reviewing security?** Read the [Security Architecture](./security/security.md) guide covering RBAC roles, browser protection, eBPF safety, Gitleaks/Cargo Audit configs, and container hardening.
- **Deploying kWALL?** Follow the [Deployment Guide](./deployment/deployment.md) and the [Database Guide (`kwall-db`)](./deployment/database.md).
- **Contributing or releasing?** Check the [GitHub Workflows & Branch Pipeline](./architecture/branch-pipeline.md) guide covering all 5 workflows (`branch-policy`, `ci`, `kwall-test`, `kwall-helm`, and `release`).

---

## Documentation Map

| Guide | What You Will Find |
|---|---|
| [Core Architectural Invariants](./architecture/0001-core-invariants.md) | The non-negotiable design rules behind kWALL's eBPF foundation, data model, safety posture, and defaults. |
| [Crates, Operator & Dashboard Reference](./architecture/crates-and-operator.md) | Plain-English tour of all 34 Rust crates, `kwall-ebpf` (XDP, TC, tracepoint, kprobe), `kwall-agent` sampling & `p95/p99` latency profiling, `kwall-cli`, all 8 `kwall-operator` controllers (+ optional `--features kube`), and the Angular/`kwall-D3` dashboard (`CrudPanelComponent`, `KwallWsService`, `roleInterceptor`). |
| [GitHub Workflows & Branch Pipeline](./architecture/branch-pipeline.md) | The `works` → `securitycheck` → `main` promotion model, all 5 GitHub Actions workflows, caching/timeouts, and `v1.0.0` release automation. |
| [API Guide](./api/api.md) | All 16 REST routes, RBAC CRUD (with `OperationalStore` audit trail), `/api/v1/openapi.json`, live Prometheus `/metrics`, and 9 `/ws/v1/{stream}` WebSocket channels. |
| [OpenAPI 3.1.0 Spec](./api/openapi.yaml) | Complete schema and route specification for `kwall-api` (22 paths, 7 schemas, including `WsFrame` and `OpenApiInfo`). |
| [Security Architecture](./security/security.md) | RBAC-only `TokenAuthenticator` + `roleInterceptor`, `xsrf_middleware` & `request_id_middleware`, browser storage rules, CORS allowlist, eBPF verifier boundary, Gitleaks/`cargo-audit` configs, and container/network hardening (including `kwall-secobs/Dockerfile.app`). |
| [Deployment Guide](./deployment/deployment.md) | Docker multi-stage images (including `kwall-secobs/Dockerfile.app`), OpenTelemetry Collector, Prometheus Operator, Envoy Gateway, Helm chart, and standalone Linux installation. |
| [Database Guide (`kwall-db`)](./deployment/database.md) | PostgreSQL 17 tables, seed scripts (`001`–`012`), query guidelines, and index strategy. |

---

## Quick Verification Commands

```bash
# Root Rust workspace (fmt, clippy -D warnings, tests)
make check

# Operator workspace (default + optional kube-rs CRD feature)
cargo fmt --all --manifest-path kwall-operator/Cargo.toml -- --check
cargo clippy --manifest-path kwall-operator/Cargo.toml --workspace --all-targets -- -D warnings
cargo test --manifest-path kwall-operator/Cargo.toml --workspace
cargo check --manifest-path kwall-operator/Cargo.toml -p kwall-crds --features kube

# RustSec audit (uses .cargo/audit.toml)
cargo audit --no-fetch

# Angular dashboard production build
cd kwall-secobs && npm run build
```
