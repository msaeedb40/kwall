# Crates, Operator & Dashboard Reference

This guide gives you a plain-English map of every major part of kWALL: the root Rust workspace, the eBPF kernel crate, the Kubernetes operator, and the Angular web dashboard.

---

## 1. Root Rust Workspace (`crates/`)

The root workspace contains **34 crates** (plus the standalone `#![no_std]` kernel crate `kwall-ebpf`). It targets Rust edition `2021` (`rust-version = "1.82"`), forbids `unsafe` code, and enables strict Clippy lints (`unwrap_used`, `expect_used`, `panic`, `todo`, `unimplemented`, `cast_possible_truncation`, `cast_sign_loss`).

### Core Building Blocks
| Crate | What It Does |
|---|---|
| `kwall-common` | Strongly typed IDs (`EventId`, `HostId`, `FlowId`, `PolicyId`, `IncidentId`, `AgentId`), `TimestampNs`, and the four-role RBAC permission matrix. |
| `kwall-core` | Defines `UnifiedEvent` (schema version `1`) and core pipeline traits (`EventSource`, `EventProcessor`, `PolicyEvaluator`, `EventExporter`, `ResponseExecutor`). |
| `kwall-config` | Loads and validates TOML/YAML configuration with safe defaults (`audit` mode, `automatic_blocking = false`, `rbac.enabled = true`). |
| `kwall-pipeline` | Runs a bounded, backpressure-aware queue that fans events out to security, observability, and analytics stages—dropping low-priority telemetry first under load. |
| `kwall-storage` | Separates hot operational state (PostgreSQL), time-series metrics export, and cold/object archival behind `OperationalStore`. |

### eBPF Foundation
| Crate | What It Does |
|---|---|
| `kwall-ebpf` | `#![no_std]` Aya kernel crate containing `KWALL_EVENTS` (16 MiB ring buffer), `KWALL_PACKET_STATS` (`PerCpuArray`), `kwall_xdp_stats` (index 0), `kwall_tc_stats` (index 1), `kwall_sched_process_exec` tracepoint, and `kwall_kprobe_hook` (`EventKind::KernelProbe`). Built separately with nightly + `bpf-linker`. |
| `kwall-ebpf-events` | Safe, `no_std`-compatible decoder for fixed-width event frames (`EventHeader` 32 B, `ProcessExecPayload` 32 B, `PacketEventPayload` 24 B with `to_le_bytes()` / `decode()`, `EVENT_ABI_VERSION = 1`). |
| `kwall-ebpf-maps` | Shared BPF map specifications, naming conventions, and utilization telemetry. |
| `kwall-ebpf-verifier` | Unprivileged preflight checks (kernel version, `/sys/kernel/btf/vmlinux`, BPF LSM) and fallback recommendations. |
| `kwall-ebpf-loader` | eBPF program lifecycle, attachment tracking, and graceful fallback planning. |

### Network Security
| Crate | What It Does |
|---|---|
| `kwall-network` | Common network types, CIDR matching, and DDoS rate-tracking helpers. |
| `kwall-flow` | Network flow lifecycle tracking and traffic aggregation. |
| `kwall-firewall` | Declarative firewall policy compiler and fast-path rule evaluator. |
| `kwall-dns` | DNS query observability and malicious domain enforcement. |
| `kwall-ids` | Signature-based Intrusion Detection System emitting alerts on `UnifiedEvent`. |
| `kwall-ips` | Intrusion Prevention System with dynamic TTL blocklists, safe allowlists, and rollback. |

### Kernel, Runtime & Environment Context
| Crate | What It Does |
|---|---|
| `kwall-kernel` | Kernel behavior and integrity monitoring. |
| `kwall-process` | Process lifecycle tracking and suspicious execution detection. |
| `kwall-filesystem` | File access monitoring and File Integrity Monitoring (FIM) primitives. |
| `kwall-identity` | Privilege escalation detection and RBAC-only authorization (no ABAC). |
| `kwall-container` | Container metadata resolution from Linux `cgroup_id` values. |
| `kwall-kubernetes` | Optional Kubernetes pod/namespace enrichment (cleanly disabled on standalone Linux). |
| `kwall-runtime` | Coordinates process, filesystem, and identity checks into runtime security decisions. |

### Observability, Analytics, XDR & SOAR
| Crate | What It Does |
|---|---|
| `kwall-observability` | Collects, samples, and aggregates metrics, traces, profiling, and logs (Prometheus, OTLP, JSON exporters). Includes `LatencyPercentiles` (`p95_us`, `p99_us`, `sample_count`) in `profiling/latency.rs` with nearest-rank calculation for both raw samples and histogram buckets. |
| `kwall-analytics` | Statistical baselines and deviations using fixed-width integer math. |
| `kwall-behavior` | Behavioral anomaly detection for processes, outbound traffic, and lateral movement. |
| `kwall-threat-intel` | IOC feed store, MITRE ATT&CK mapping, and risk scoring. |
| `kwall-threat` | Synthesizes event severity, behavior, and threat intelligence into unified threat detections. |
| `kwall-correlation` | Links related network, process, container, and trace signals across domains. |
| `kwall-xdr` | Creates, deduplicates, and tracks XDR incidents through their lifecycle. |
| `kwall-soar` | Executes RBAC-authorized playbooks (`Permission::ExecuteResponse`), defaulting to dry-run with an audit trail. |

### Runnable Binaries & API Gateway
| Crate | What It Does |
|---|---|
| `kwall-agent` | Node agent for standalone Linux servers or Kubernetes DaemonSets. Connects `BoundedEventQueue` → `AdaptiveSampler` (never drops `High`/`Critical`) → `EventFanOut`, with bounded 256-sample `LatencyPercentiles` tracking (zero Kubernetes dependency). |
| `kwall-server` | Control plane server coordinating registered agents and policies. |
| `kwall-cli` | CLI tool (`preflight`, `validate-config <path>`, `version`). |
| `kwall-api` | Axum REST & WebSocket gateway (`/healthz`, live Prometheus `/metrics`, `/api/v1/openapi.json`, 16 module routes, RBAC CRUD backed by `OperationalStore` audit logs, 9 `/ws/v1/{stream}` routes with bounded `EventBroadcaster`, pluggable `TokenAuthenticator`, `request_id_middleware`, `xsrf_middleware`, and strict CORS). |

### Using `kwall-cli`
```bash
kwall-cli preflight                 # Print JSON report of kernel version, BTF, ringbuf, and LSM support
kwall-cli validate-config <path>    # Validate a TOML or YAML config file against safe defaults
kwall-cli version                   # Show the kwall-cli version
```

---

## 2. Kubernetes Operator (`kwall-operator/`)

Separate Rust workspace with `unsafe_code = "forbid"` and strict Clippy lints. CRDs represent **desired state and rollout status only**—never high-volume telemetry.

### The 7 CRD API Groups (`kwall-crds`)
1. `security.kwall.io`
2. `network.kwall.io`
3. `observability.kwall.io`
4. `detection.kwall.io`
5. `response.kwall.io`
6. `xdr.kwall.io`
7. `system.kwall.io`

Standard condition types: `Accepted`, `Ready`, `ProgramLoaded`, `ProgramAttached`, `Enforced`, `Degraded`, and `Failed`.

### Operator Crates & 8 Controllers
All 8 domain controllers implement the idempotent `Reconciler<Spec>` trait from `kwall-operator-core` with validation and `Ready` / `Disabled` / `Degraded` / `Failed` status transitions.

| Crate | Controller Struct & Managed CRDs |
|---|---|
| `kwall-crds` | CRD API groups, `Condition`, `NodeRolloutStatus`, `PolicyStatus`, desired-state specs for all 7 API groups (`KwallSecurityPolicySpec::validate()`), and optional `--features kube` deriving `kube::CustomResource` + `schemars::JsonSchema` (`kube 0.98.0`, `k8s-openapi 0.24.0`, `schemars 0.8.22`). |
| `kwall-operator-core` | `Reconciler<Spec>`, `ReconcileAction`, `FinalizerPhase`, `next_finalizer_phase()`, exponential backoff, and `ready_status` / `degraded_status` / `failed_status`. |
| `kwall-security-controller` | `SecurityPolicyController` — `KwallSecurityPolicy` (`security.kwall.io`) |
| `kwall-network-controller` | `NetworkPolicyController` — `KwallNetworkPolicy`, `KwallIPSet`, `KwallDDoSProtection` (`network.kwall.io`) |
| `kwall-ebpf-controller` | `EbpfController` — eBPF hook rollout state (`KwallAgentSpec`) |
| `kwall-observability-controller` | `ObservabilityController` — `KwallObservability`, collectors, profiling (`observability.kwall.io`) |
| `kwall-detection-controller` | `DetectionRuleController` — `KwallDetectionRule`, `KwallBehaviorPolicy` (`detection.kwall.io`) |
| `kwall-xdr-controller` | `XdrPolicyController` — `KwallXDRPolicy` (`xdr.kwall.io`) |
| `kwall-soar-controller` | `SoarPlaybookController` — `KwallPlaybook`, `KwallResponsePolicy` (`response.kwall.io`) |
| `kwall-agent-controller` | `AgentController` — `KwallAgent`, `KwallConfig`, `KwallUpgrade` (`system.kwall.io`) |

---

## 3. Angular Web Dashboard (`kwall-secobs/`)

- **Stack:** Angular `22.3.0`, TypeScript `^6.0.0`, Tailwind CSS `^4.0.0` (`@tailwindcss/postcss`), D3 `^7.9.0`, RxJS `^7.8.0`.
- **Security rules:** Zero explicit `any` types and zero `localStorage` usage (enforced in CI).
- **Single `<main>` shell:** `src/main.ts` renders `<router-outlet />` directly so each page owns exactly one `<h1>` heading inside `ShellComponent`.
- **Production serving (`nginx.conf`):** Port `8080`, security headers (`nosniff`, `DENY`, `strict-origin-when-cross-origin`), gzip, `/healthz` (`200 ok`), 1-year immutable asset caching, SPA fallback to `/index.html`.
- **Local dev proxy (`proxy.conf.json`):** Forwards `/api`, `/healthz`, and `/ws` from `http://localhost:4200` to `http://127.0.0.1:8080`.

### `kwall-D3` Visualization Library (`src/app/kwall-D3/`)
- **Charts:** `TimeSeriesChartComponent` (dashed gridlines, area fill, point markers, single-pass `chartPoints` signal, accessible data table toggle), `BarChartComponent`, `GaugeChartComponent`, `HeatmapChartComponent`, and `SparklineComponent` (all handle empty states and clamp non-finite/negative values).
- **Graphs:** `TopologyGraphComponent` (keyboard-focusable rows with Enter/Space selection and `.badge-critical`/`.badge-low` status pills).
- **Utilities (`utils/render.utils.ts`):** `createRafCoalescer`, `createCancellableRafCoalescer`, stack-safe `computeMax`, `computePercentile`, and `computeLatencyPercentiles` (`p95Us`, `p99Us`, `sampleCount`).

### Shared Components, Services & Layouts
- **`CrudPanelComponent`:** Reusable RBAC-gated CRUD panel wired to `/api/v1/{module}/items` (create, filter, sort, bulk enable/disable/delete, inspect, inline edit, duplicate, JSON import/export).
- **`KwallWsService` (`core/websocket/`):** Typed `stream<T>()` Observable over `WsFrame<T>` with runtime frame guard, exponential-backoff reconnect, and clean unsubscribe teardown.
- **`roleInterceptor` (`core/interceptors/`):** Attaches `X-Kwall-Role` from `AuthStateService` and fails closed to `viewer`.
- **`DataTableComponent`:** Generic typed table with numeric-aware sorting (`localeCompare(..., { numeric: true, sensitivity: 'base' })`), `aria-sort`, and `↑`/`↓` indicators.
- **`SeverityBadgeComponent`:** Icon + text badge backed by a `computed` signal.
- **`HasPermissionDirective`:** RBAC structural directive that avoids recreating embedded views when permission is unchanged.
- **`DurationPipe`:** Formats `µs`, `ms`, `s`, `m`, and `h` (used for **p95/p99** latency cards in `MetricsComponent`).
- **`ErrorLayoutComponent` & `AuthLayoutComponent`:** Consistent dark-theme layouts using Tailwind v4 kWALL tokens.

### Lazy-Loaded Feature Routes (`src/app/app.routes.ts`)
`overview`, `security`, `network`, `firewall`, `threats`, `runtime`, `flows`, `observability`, `metrics` (with **p95 & p99 Latency** cards), `logs`, `events`, `kubernetes`, `xdr`, `incidents`, `threat-intelligence`, `soar`, and `administration`.
