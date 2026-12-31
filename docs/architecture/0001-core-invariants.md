# kWALL Architecture Decision Records (Phase 0)

## Architectural Invariants

1. **One Shared eBPF Foundation → Two Pipelines → One Control/Intelligence Plane**  
   Security and observability share kernel instrumentation and the unified event schema (`kwall-core`) without duplicating hooks.
2. **Kernel Fast-Path Independence**  
   Packet, flow, and runtime enforcement executes in the kernel fast path without requiring the Rust daemon to process every packet or event.
3. **Kubernetes Independence**  
   Core eBPF enforcement and `kwall-agent` run on standalone Linux hosts without Kubernetes. Kubernetes adds declarative control via CRDs, `kwall-operator`, and `kwall-helm`.
4. **CRDs for Desired State Only**  
   High-volume flows, metrics, logs, and raw security events never live in CRDs.
5. **Metrics vs. Events**  
   Prometheus/Alertmanager handles metrics and alert rules; raw security events flow through kWALL's event pipeline to XDR and SOAR.
6. **Gateway & Frontend Separation**  
   Envoy Gateway (via Kubernetes Gateway API) is the single API gateway. `kwall-secobs` (Angular) is served as static assets and communicates exclusively through `kwall-api` (Rust/Axum).
7. **Preflight vs. Authoritative Verifier**  
   The Linux kernel verifier is the authoritative security boundary. `kwall-ebpf-verifier` performs preflight compatibility checks and diagnostics only.
8. **RBAC-Only Authorization**  
   Authorization uses RBAC only. ABAC is intentionally excluded to keep policy evaluation deterministic, auditable, and least-privilege.
9. **Architecture-Independent Rust Types**  
   Do not use `usize` or `isize` in domain structs, wire protocols, serialized schemas, or eBPF ABI/map/event definitions. Always use explicit fixed-width integers (`u8`, `u16`, `u32`, `u64`, `i32`, `i64`).
