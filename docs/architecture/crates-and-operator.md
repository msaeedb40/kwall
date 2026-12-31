# Crates, Operator & Dashboard Reference

This guide gives you a plain-English map of every major part of kWALL: the root Rust workspace, the eBPF kernel crate, the Kubernetes operator, and the Angular web dashboard.

---

## 1. Root Rust Workspace (`crates/`)

The root workspace contains **34 crates** (plus the standalone `#![no_std]` kernel crate `kwall-ebpf`). It targets Rust edition `2021` (`rust-version = "1.82"`), forbids `unsafe` code, and enables strict Clippy lints (`unwrap_used`, `expect_used`, `panic`, `todo`, `unimplemented`, `cast_possible_truncation`, `cast_sign_loss`).

### Core Building Blocks
These crates define the shared vocabulary, configuration, event flow, and storage interfaces used everywhere else.

| Crate | What It Does |
|---|---|
| `kwall-common` | Provides strongly typed IDs (`EventId`, `HostId`, `FlowId`, `PolicyId`, `IncidentId`, `AgentId`), `TimestampNs`, and the four-role RBAC permission matrix. |
| `kwall-core` | Defines `UnifiedEvent` (schema version `1`) and core pipeline traits (`EventSource`, `EventProcessor`, `PolicyEvaluator`, `EventExporter`, `ResponseExecutor`). |
| `kwall-config` | Loads and validates TOML/YAML configuration with safe defaults (`audit` mode, `automatic_blocking = false`, `rbac.enabled = true`). |
| `kwall-pipeline` | Runs a bounded, backpressure-aware queue that fans events out to security, observability, and analytics stages—dropping low-priority telemetry first if queues fill up. |
| `kwall-storage` | Separates hot operational state (PostgreSQL), time-series metrics export, and cold/object archival behind the `OperationalStore` trait. |

### eBPF Foundation
These crates handle everything between the Linux kernel and user space.

| Crate | What It Does |
|---|---|
| `kwall-ebpf` | The `#![no_std]` Aya kernel crate containing `KWALL_EVENTS` (16 MiB ring buffer), `KWALL_PACKET_STATS` (`PerCpuArray`), XDP packet stats, and the `sched_process_exec` tracepoint. Built separately with nightly + `bpf-linker`. |
| `kwall-ebpf-events` | Safe, `no_std`-compatible decoder for fixed-width event frames (`EventHeader` 32 B, `ProcessExecPayload` 32 B, `PacketEventPayload` 24 B, `EVENT_ABI_VERSION = 1`). |
| `kwall-ebpf-maps` | Shared BPF map specifications, naming conventions, and utilization telemetry. |
| `kwall-ebpf-verifier` | Runs unprivileged preflight checks (kernel version, `/sys/kernel/btf/vmlinux`, BPF LSM) and recommends fallbacks when features are missing. |
| `kwall-ebpf-loader` | Manages eBPF program lifecycle, attachment tracking, and graceful fallback planning. |

### Network Security
| Crate | What It Does |
|---|---|
| `kwall-network` | Common network types, CIDR matching, and DDoS rate-tracking helpers. |
| `kwall-flow` | Tracks network flows from creation through close and aggregates traffic statistics. |
| `kwall-firewall` | Compiles declarative firewall policies and evaluates rules on the fast path. |
| `kwall-dns` | Observes DNS queries and supports blocking malicious domains. |
| `kwall-ids` | Signature-based Intrusion Detection System that raises alerts on matching `UnifiedEvent` records. |
| `kwall-ips` | Intrusion Prevention System with dynamic TTL blocklists, safe allowlists, and rollback. |

### Kernel, Runtime & Environment Context
| Crate | What It Does |
|---|---|
| `kwall-kernel` | Monitors kernel behavior and integrity signals. |
| `kwall-process` | Tracks process lifecycles and flags suspicious executions. |
| `kwall-filesystem` | Monitors file access and provides File Integrity Monitoring (FIM) primitives. |
| `kwall-identity` | Detects privilege escalation and reinforces RBAC-only authorization (no ABAC). |
| `kwall-container` | Resolves container metadata from Linux `cgroup_id` values. |
| `kwall-kubernetes` | Optionally enriches events with Kubernetes pod/namespace metadata; cleanly disabled on standalone Linux hosts. |
| `kwall-runtime` | Coordinates process, filesystem, and identity checks into unified runtime security decisions. |

### Observability, Analytics, XDR & SOAR
| Crate | What It Does |
|---|---|
| `kwall-observability` | Collects, samples, and aggregates metrics, traces, profiling data, and logs with Prometheus, OTLP, and JSON exporters. |
| `kwall-analytics` | Computes statistical baselines and deviations using fixed-width integer math. |
| `kwall-behavior` | Detects behavioral anomalies in processes, outbound traffic, and lateral movement. |
| `kwall-threat-intel` | Stores IOC feeds, maps activity to MITRE ATT&CK techniques, and calculates risk scores. |
| `kwall-threat` | Combines event severity, behavior, and threat intelligence into unified threat detections. |
| `kwall-correlation` | Links related network, process, container, and trace signals across domains. |
| `kwall-xdr` | Creates, deduplicates, and tracks XDR incidents through their lifecycle. |
| `kwall-soar` | Executes RBAC-authorized playbooks (`Permission::ExecuteResponse`), defaulting to safe dry-run execution with an audit trail. |

### Runnable Binaries & API Gateway
| Crate | What It Does |
|---|---|
| `kwall-agent` | The node agent that runs on standalone Linux servers or as a Kubernetes DaemonSet. |
| `kwall-server` | The control plane server that coordinates registered agents and distributes policies. |
| `kwall-cli` | Handy command-line tool for preflight checks, config validation, and version reporting. |
| `kwall-api` | The Axum REST and WebSocket API gateway (`/healthz`, `/metrics`, 16 module routes, RBAC CRUD, 9 WebSocket channels, strict CORS). |

### Using `kwall-cli`
```bash
kwall-cli preflight                 # Print JSON report of kernel version, BTF, ringbuf, and LSM support
kwall-cli validate-config <path>    # Validate a TOML or YAML config file against safe defaults
kwall-cli version                   # Show the kwall-cli version
```

---

## 2. Kubernetes Operator (`kwall-operator/`)

`kwall-operator` is a separate Rust workspace with the same strict safety posture (`unsafe_code = "forbid"` and Clippy warnings denied in CI). Its CRDs model **desired state and rollout status only**—never high-volume telemetry.

### The 7 CRD API Groups (`kwall-crds`)
1. `security.kwall.io`
2. `network.kwall.io`
3. `observability.kwall.io`
4. `detection.kwall.io`
5. `response.kwall.io`
6. `xdr.kwall.io`
7. `system.kwall.io`

Controllers report progress using standard condition types: `Accepted`, `Ready`, `ProgramLoaded`, `ProgramAttached`, `Enforced`, `Degraded`, and `Failed`.

### Operator Crates & 8 Controllers
| Crate | What It Manages |
|---|---|
| `kwall-crds` | CRD API group constants, `Condition`, `NodeRolloutStatus`, `PolicyStatus`, and `KwallSecurityPolicySpec`. |
| `kwall-operator-core` | Shared reconciliation helpers: finalizers, exponential backoff, and status updates. |
| `kwall-security-controller` | `KwallSecurityPolicy` (`security.kwall.io`) |
| `kwall-network-controller` | `KwallNetworkPolicy`, `KwallIPSet`, and `KwallDDoSProtection` (`network.kwall.io`) |
| `kwall-ebpf-controller` | eBPF program lifecycle and node rollout state |
| `kwall-observability-controller` | `KwallObservability`, collectors, and profiling (`observability.kwall.io`) |
| `kwall-detection-controller` | `KwallDetectionRule` and `KwallBehaviorPolicy` (`detection.kwall.io`) |
| `kwall-xdr-controller` | `KwallXDRPolicy` (`xdr.kwall.io`) |
| `kwall-soar-controller` | `KwallPlaybook` and `KwallResponsePolicy` (`response.kwall.io`) |
| `kwall-agent-controller` | `KwallAgent`, `KwallConfig`, and `KwallUpgrade` (`system.kwall.io`) |

---

## 3. Angular Web Dashboard (`kwall-secobs/`)

`kwall-secobs` is the web UI for security analysts, operators, and administrators.

- **Stack:** Angular `22.3.0`, TypeScript `^6.0.0`, Tailwind CSS `^4.0.0` (`@tailwindcss/postcss`), D3 `^7.9.0`, and RxJS `^7.8.0`.
- **Security rules:** Zero explicit `any` types and zero `localStorage` usage (both verified automatically in CI).
- **Production serving (`nginx.conf`):** Listens on port `8080` with `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: strict-origin-when-cross-origin`, gzip compression, a `/healthz` endpoint returning `200 ok`, 1-year caching for immutable hashed assets, and SPA fallback to `/index.html`.
- **Local dev proxy (`proxy.conf.json`):** Forwards `/api`, `/healthz`, and `/ws` from `http://localhost:4200` to `http://127.0.0.1:8080`.

### Lazy-Loaded Views (`src/app/app.routes.ts`)
Each area of the platform loads on demand as its own route:
`overview`, `security`, `network`, `firewall`, `threats`, `runtime`, `flows`, `observability`, `metrics`, `logs`, `events`, `kubernetes`, `xdr`, `incidents`, `threat-intelligence`, `soar`, and `administration`.
