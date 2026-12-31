# kWALL Documentation

Welcome to the **kWALL** documentation.

kWALL is a **Linux-native security and observability platform** written in Rust and powered by **eBPF**. It observes what happens inside the Linux kernel—network packets, flows, DNS queries, processes, files, and containers—and turns that signal into real-time firewalling, intrusion detection/prevention, monitoring, cross-domain XDR incidents, and automated SOAR response.

You can run kWALL on a single standalone Linux server or across a full Kubernetes cluster with an operator, dashboard, PostgreSQL database, Envoy Gateway, OpenTelemetry Collector, and Prometheus.

---

## Where to Start

- **New to the project?** Read [Core Architectural Invariants](./architecture/0001-core-invariants.md) to understand the rules kWALL is built around, then browse [Crates, Operator & Dashboard Reference](./architecture/crates-and-operator.md) for a map of the codebase.
- **Working with the API or UI?** Start with the [API Guide](./api/README.md) and the machine-readable [OpenAPI 3.1.0 Specification](./api/openapi.yaml).
- **Reviewing security?** Read the [Security Architecture](./security/README.md) guide covering roles and permissions, browser protection, eBPF safety, and container hardening.
- **Deploying kWALL?** Follow the [Deployment Guide](./deployment/README.md) and the [Database Guide (`kwall-db`)](./deployment/database.md).
- **Contributing code?** Check the [GitHub Branch Promotion Pipeline](./architecture/branch-pipeline.md) before opening a pull request.

---

## Documentation Map

| Guide | What You Will Find |
|---|---|
| [Core Architectural Invariants](./architecture/0001-core-invariants.md) | The non-negotiable design rules behind kWALL's eBPF foundation, data model, safety posture, and defaults. |
| [Crates, Operator & Dashboard Reference](./architecture/crates-and-operator.md) | A plain-English tour of all 34 Rust workspace crates, `kwall-ebpf`, `kwall-cli`, the Kubernetes operator, and the Angular dashboard. |
| [GitHub Branch Promotion Pipeline](./architecture/branch-pipeline.md) | How changes move safely from `works` to `securitycheck` to `main`, and what CI verifies on every push and PR. |
| [API Guide](./api/README.md) | All REST, CRUD, health, metrics, and WebSocket endpoints with examples and role requirements. |
| [OpenAPI 3.1.0 Spec](./api/openapi.yaml) | Complete schema and route specification for `kwall-api`. |
| [Security Architecture](./security/README.md) | How kWALL protects users, APIs, kernels, containers, and cluster networks. |
| [Deployment Guide](./deployment/README.md) | Step-by-step overview for Docker, OpenTelemetry, Prometheus Operator, Envoy Gateway, Helm, and standalone Linux hosts. |
| [Database Guide (`kwall-db`)](./deployment/database.md) | PostgreSQL 17 tables, seed scripts, query guidelines, and why each index type was chosen. |
