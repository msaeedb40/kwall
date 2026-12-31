# ADR 0001: Core Architectural Invariants

- **Status:** Accepted
- **Applies to:** Root Rust workspace (`crates/*`), `crates/kwall-ebpf`, `kwall-operator`, `kwall-api`, `kwall-secobs`, and `kwall-db`

## Why This Document Exists

kWALL brings together network security, kernel and runtime monitoring, observability, XDR, and SOAR in one platform. As features grow, it is easy for different teams or crates to drift apart—creating duplicate event formats, unsafe shortcuts, or brittle dependencies.

These seven invariants are the **ground rules** that keep kWALL fast, portable, safe by default, and easy to reason about.

---

## The Seven Invariants

### 1. One Shared eBPF Foundation and Event Schema
Rather than running separate sensors for security and observability, kWALL attaches a shared set of eBPF programs (`crates/kwall-ebpf`) that write fixed-size binary frames into a single `16 MiB` BPF Ring Buffer (`KWALL_EVENTS`) and per-CPU counter array (`KWALL_PACKET_STATS`).

In user space, `kwall-ebpf-events` decodes those frames into the shared `UnifiedEvent` model (`crates/kwall-core`, schema version `1`). Every downstream engine—firewall, IDS/IPS, runtime security, metrics, tracing, XDR, and SOAR—reads the exact same event shape.

### 2. The Kernel Fast Path Never Waits on User Space
Packet filtering and low-level enforcement hooks (`XDP`, `TC`, tracepoints, kprobes, `fentry`/`fexit`, cgroup, and LSM) run inside the Linux kernel. They do not block waiting for a user-space daemon to respond. By default, `fail_safe_kernel_enforcement` is `true` so traffic keeps flowing safely even if a user-space component restarts.

### 3. Works on Standalone Linux *and* Kubernetes
You do not need Kubernetes to use kWALL. `kwall-agent` runs directly on a standalone Linux server. When you *do* run on Kubernetes, `kwall-operator` (a separate Rust workspace with 7 CRD API groups and 8 controllers) and `deployments/kwall-helm` layer declarative cluster management on top.

Kubernetes CRDs store **desired state and rollout status only**—never high-volume telemetry.

### 4. RBAC-Only Authorization (No ABAC)
Access control uses four clear roles defined in `kwall-common::Role`: `viewer`, `analyst`, `operator`, and `admin`. Attribute-Based Access Control (ABAC) is deliberately excluded across the API, domain types, and database schema so permissions stay simple to audit. Configurations with `rbac.enabled = false` are rejected at startup.

### 5. Architecture-Independent Fixed-Width Integers
Different CPU architectures can disagree on the size of `usize` and `isize`. To keep binary layouts and wire formats identical everywhere, kWALL uses explicit fixed-width integers (`u8`, `u16`, `u32`, `u64`, `i32`, `i64`) across domain models, API payloads, and the eBPF ABI. Clippy warns on `cast_possible_truncation` and `cast_sign_loss`.

The shared eBPF header (`kwall-ebpf-events::EventHeader`, `EVENT_ABI_VERSION = 1`) is always exactly **32 bytes**, little-endian:

| Byte Offset | Field | Type | Size | What It Holds |
|---|---|---|---|---|
| `0` | `abi_version` | `u16` | 2 B | Event format version (`1`) |
| `2` | `kind` | `u16` | 2 B | Event type (packet, flow, DNS, exec, etc.) |
| `4` | `payload_len` | `u32` | 4 B | Length of the payload bytes that follow |
| `8` | `timestamp_ns` | `u64` | 8 B | Event timestamp in nanoseconds |
| `16` | `pid` | `u32` | 4 B | Linux process/thread ID |
| `20` | `tgid` | `u32` | 4 B | Thread group ID (user-space PID) |
| `24` | `cgroup_id` | `u64` | 8 B | Container/cgroup identifier |

### 6. Strict Memory Safety and Lint Discipline
- Both the root workspace (`Cargo.toml`) and `kwall-operator/Cargo.toml` set `unsafe_code = "forbid"`.
- Only `crates/kwall-ebpf` (`#![no_std]`, excluded from the root workspace) uses `unsafe` where Aya requires raw kernel map pointers.
- Clippy warns on `unwrap_used`, `expect_used`, `panic`, `todo`, and `unimplemented`, and CI treats warnings as errors.
- The Angular dashboard (`kwall-secobs`) forbids both explicit `any` types and `localStorage` usage.

### 7. Safe Defaults and Bounded Resources
Out of the box, kWALL prefers safety and predictability over aggressive blocking:

| Setting | Default | Why |
|---|---|---|
| `enforcement.mode` | `audit` | Observe and log before actively blocking |
| `enforcement.automatic_blocking` | `false` | Automated blocking requires explicit opt-in |
| `enforcement.fail_safe_kernel_enforcement` | `true` | Keep fast path independent of user-space restarts |
| `pipeline.ring_buffer_queue_capacity` | `16_384` | Prevent unbounded memory growth under spikes |
| `pipeline.batch_size` | `256` | Process events in predictable batches |
| `pipeline.prioritize_security_events` | `true` | Drop low-priority telemetry first under backpressure |
| `api.bind_address` / `port` | `127.0.0.1:8080` | Bind locally by default |
| `api.request_timeout_ms` | `10_000` | Avoid hung HTTP requests |
| `api.metrics_port` | `9090` | Dedicated Prometheus scrape port |

`KwallConfig::validate()` enforces these invariants and refuses empty node names, zero queue capacity, invalid batch sizes, zero ports, or disabled RBAC.

---

## Practical Rules for Contributors
- If you change the binary layout of an eBPF event, bump `EVENT_ABI_VERSION` and update the docs.
- If you add a new API endpoint, assign it a `kwall_common::Permission` and update both `crates/kwall-api/src/openapi/mod.rs` and [docs/api/openapi.yaml](../api/openapi.yaml).
- Keep all new user-space crates free of `unsafe` code.
