# kWALL

![kWALL](./kwall.jpeg)

**kWALL** is a Rust-based, eBPF-powered Linux-native security and observability platform. It unifies network protection, kernel/runtime security, continuous observability, XDR, and SOAR across standalone Linux servers, containers, and Kubernetes workloads.

---

## Architecture Overview

```mermaid
flowchart TB
  subgraph Kernel["Linux Kernel (Fast Path)"]
    EBPF["XDP / TC / Tracepoints / Kprobes / Fentry-Fexit / Cgroup / LSM"]
    MAPS["BPF Maps & Ring Buffer"]
    EBPF --> MAPS
  end

  subgraph Node["kwall-agent (Standalone Linux or DaemonSet)"]
    PIPE["Unified Event Pipeline (Bounded, Backpressure-Aware)"]
    MAPS --> PIPE
  end

  subgraph Core["Rust Control & Intelligence Plane"]
    SEC["Security: Firewall / Flow / DNS / IDS / IPS / Runtime"]
    OBS["Observability: Metrics / Tracing / Profiling / Logging"]
    XDR["Threat Intel, Correlation, XDR & SOAR"]
    DB["kwall-db (PostgreSQL 17)"]
    PIPE --> SEC
    PIPE --> OBS
    SEC --> XDR
    OBS --> XDR
    XDR --> DB
  end

  subgraph Edge["Gateway, API & Dashboard"]
    GW["Envoy Gateway (Gateway API + TLS + JWT)"]
    API["kwall-api (Rust / Axum REST + WS + RBAC + CORS)"]
    UI["kwall-secobs (Angular 22.3.0 + Tailwind v4 + D3)"]
    PROM["Prometheus Operator & Alertmanager"]
    OTEL["OpenTelemetry Collector (OTLP)"]
    UI --> GW --> API
    API --> Core
    OBS --> OTEL --> PROM
    PROM --> XDR
  end
```

### Non-Negotiable Design Principles
- **One Shared eBPF Foundation** feeding both Security and Observability pipelines via a single `UnifiedEvent` schema.
- **Kernel Fast-Path Independence** — enforcement runs in the kernel fast path without blocking on user space.
- **Standalone Linux & Kubernetes Parity** — `kwall-agent` operates without Kubernetes; `kwall-operator` + `kwall-helm` add declarative CRD management.
- **RBAC-Only Authorization** — `viewer`, `analyst`, `operator`, `admin` (**no ABAC**).
- **Architecture-Independent Rust Types** — explicit fixed-width integers (`u8`, `u16`, `u32`, `u64`, `i32`, `i64`) across domain, wire, and eBPF ABI contracts.
- **Safe Defaults** — `audit` enforcement mode, `automatic_blocking: false`, bounded queues, strict CORS allowlist, CSRF/XSRF protection, bounded HTTP timeouts, and zero `localStorage` usage.

---

## Repository Structure

```text
kwall/
├── crates/                      # 34 root Rust workspace crates (+ no_std kwall-ebpf)
│   ├── kwall-common/            # Strong IDs, TimestampNs, RBAC matrix
│   ├── kwall-core/              # UnifiedEvent schema & pipeline traits
│   ├── kwall-config/            # TOML/YAML config with secure defaults
│   ├── kwall-ebpf*/             # Aya eBPF ABI, maps, verifier preflight, loader, kernel crate
│   ├── kwall-pipeline/          # Bounded prioritized queue & fan-out dispatcher
│   ├── kwall-storage/           # OperationalStore trait & PostgreSQL DDL
│   ├── kwall-network/ kwall-flow/ kwall-firewall/ kwall-dns/ kwall-ids/ kwall-ips/
│   ├── kwall-kernel/ kwall-process/ kwall-filesystem/ kwall-identity/ kwall-container/ kwall-kubernetes/ kwall-runtime/
│   ├── kwall-observability/     # Metrics, tracing, profiling, logging, exporters (Prometheus, OTLP, JSON)
│   ├── kwall-analytics/ kwall-behavior/ kwall-threat-intel/ kwall-threat/ kwall-correlation/
│   ├── kwall-xdr/ kwall-soar/
│   └── kwall-agent/ kwall-server/ kwall-cli/ kwall-api/
├── kwall-operator/              # Separate Rust workspace: CRDs (7 API groups) & 8 controllers
├── kwall-secobs/                # Angular 22.3.0 + Tailwind CSS v4 + D3 dashboard (strict TS, zero `any`)
├── kwall-db/                    # PostgreSQL 17 schema, hash/covering/partial/GIN/BRIN indexes, JOIN views & psql-variable seeds
├── infrastructure/
│   ├── gateway/                 # Envoy Gateway API, TLS (cert-manager), least-privilege NetworkPolicies
│   └── monitoring/              # kwall-prometheus-operator & OpenTelemetry Collector
├── deployments/
│   ├── docker/                  # Multi-stage Dockerfiles (agent, api, server, operator, db, otel, prometheuse)
│   └── kwall-helm/              # Helm chart linking kwall-secobs -> kwall-api -> kwall-server/db/otel + CRDs
├── docs/                        # Architecture, API, security & deployment documentation
└── .github/workflows/           # Branch policy enforcement & CI/CD pipeline
```

---

## Documentation

- [docs/docs.md](./docs/docs.md) — full documentation index (`v1.0.0`).
- [docs/architecture/0001-core-invariants.md](./docs/architecture/0001-core-invariants.md) — core architectural invariants.
- [docs/architecture/crates-and-operator.md](./docs/architecture/crates-and-operator.md) — all 34 Rust crates, `p95/p99` latency profiling, `kwall-operator` CRDs/controllers, and `kwall-secobs` / `kwall-D3`.
- [docs/architecture/branch-pipeline.md](./docs/architecture/branch-pipeline.md) — GitHub branch promotion pipeline (`works` → `securitycheck` → `main`) and all 5 workflows.
- [docs/api/api.md](./docs/api/api.md) & [docs/api/openapi.yaml](./docs/api/openapi.yaml) — REST, CRUD, WebSocket, and RBAC API docs.
- [docs/security/security.md](./docs/security/security.md) — RBAC, CSRF/XSRF, CORS, eBPF verifier boundary, Gitleaks/`cargo-audit`, and container hardening.
- [docs/deployment/deployment.md](./docs/deployment/deployment.md) — Docker, `kwall-db`, OpenTelemetry, Prometheus Operator, and Helm deployment guide.
- [docs/deployment/database.md](./docs/deployment/database.md) — PostgreSQL 17 operational schema (`001`–`012`) and indexing strategy.

---

## Quick Start

### 1. Rust Workspace (Backend & Agent)
```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace

# Inspect host kernel / BTF compatibility
cargo run -p kwall-cli -- preflight

# Run kwall-api locally (http://127.0.0.1:8080)
cargo run -p kwall-api
```

### 2. Operator Workspace
```bash
cargo clippy --manifest-path kwall-operator/Cargo.toml --workspace --all-targets -- -D warnings
cargo test --manifest-path kwall-operator/Cargo.toml --workspace
```

### 3. Angular Dashboard (`kwall-secobs`)
```bash
cd kwall-secobs
npm install
npm start          # dev server at http://localhost:4200 (proxies /api, /healthz, /ws -> :8080)
npm run build      # production build with bundle budgets
```

### 4. Helm Deployment
```bash
helm lint ./deployments/kwall-helm
helm upgrade --install kwall ./deployments/kwall-helm \
  --namespace kwall-system \
  --create-namespace
```

---

## GitHub Workflows & Branch Pipeline

| Branch | Role | Allowed PR Target |
|---|---|---|
| `works` | Development | `securitycheck` only (**never `main`**) |
| `securitycheck` | Security validation & CI gate | `main` |
| `main` | Production releases (`v1.0.0`) | — |

| Workflow | Purpose |
|---|---|
| [.github/workflows/branch-policy.yml](./.github/workflows/branch-policy.yml) | Enforces `works → securitycheck` and `securitycheck → main` (supports `workflow_dispatch`) |
| [.github/workflows/ci.yml](./.github/workflows/ci.yml) | Format, Clippy, tests, eBPF preflight, SAST, SCA ([.cargo/audit.toml](./.cargo/audit.toml)), Gitleaks ([.gitleaks.toml](./.gitleaks.toml)), and build |
| [.github/workflows/kwall-test.yml](./.github/workflows/kwall-test.yml) | Focused test suite across Rust, eBPF/CLI, `kwall-secobs`, Helm, and YAML |
| [.github/workflows/kwall-helm.yml](./.github/workflows/kwall-helm.yml) | Strict `helm lint`, template rendering, schema validation, and chart packaging |
| [.github/workflows/release.yml](./.github/workflows/release.yml) | Builds `v1.0.0` release archives, generates `install.sh` + `SHA256SUMS.txt`, and publishes GitHub Releases |
