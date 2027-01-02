# Deployment Guide

You can run kWALL in three ways: directly on a **standalone Linux host**, as **Docker containers**, or across a **Kubernetes cluster** using the included Helm chart, Envoy Gateway, PostgreSQL 17, OpenTelemetry Collector, and Prometheus Operator manifests.

---

## 1. Building the Docker Images

Every image in `deployments/docker/` uses a multi-stage build to keep production containers small and free of build tools.

```bash
# Core Rust services
docker build -f deployments/docker/Dockerfile.agent -t ghcr.io/kwall/kwall-agent:0.1.0 .
docker build -f deployments/docker/Dockerfile.api -t ghcr.io/kwall/kwall-api:0.1.0 .
docker build -f deployments/docker/Dockerfile.server -t ghcr.io/kwall/kwall-server:0.1.0 .
docker build -f deployments/docker/Dockerfile.operator -t ghcr.io/kwall/kwall-operator:0.1.0 .

# Dashboard frontend (multi-stage Angular build -> nginx on :8080)
docker build -f kwall-secobs/Dockerfile.app -t ghcr.io/kwall/kwall-secobs:0.1.0 ./kwall-secobs

# Database and observability stack
docker build -f deployments/docker/Dockerfile.db -t ghcr.io/kwall/kwall-db:0.1.0 .
docker build -f deployments/docker/Dockerfile.otel -t ghcr.io/kwall/kwall-otel:0.1.0 .
docker build -f deployments/docker/Dockerfile.prometheuse -t ghcr.io/kwall/kwall-prometheus:0.1.0 .
```

> **Filename note:** The Prometheus Dockerfile is currently named `Dockerfile.prometheuse`.

---

## 2. Database (`kwall-db` — PostgreSQL 17)

`kwall-db` holds **operational state only** (agents, policies, firewall rules, alerts, incidents, playbooks, IOCs, RBAC roles/users, and audit logs). High-volume metrics stay in Prometheus/TSDB.

On first startup, `Dockerfile.db` automatically executes `kwall-db/001_schema.sql` through `012_seed_network_and_dns_threats.sql` in order using:
- Database: `kwall` (`POSTGRES_DB=kwall`)
- User: `kwall` (`POSTGRES_USER=kwall`)
- Port: `5432`
- Data directory: `/var/lib/postgresql/data/pgdata`

For the full list of tables, seed scripts, and index design, see the [Database Guide](./database.md).

---

## 3. OpenTelemetry Collector

The collector receives traces, metrics, and logs over OTLP and exports metrics for Prometheus scraping. Its configuration lives in `infrastructure/monitoring/otel/otel-collector-config.yaml`.

| Component | Setting / Port |
|---|---|
| OTLP gRPC receiver | `0.0.0.0:4317` |
| OTLP HTTP receiver | `0.0.0.0:4318` |
| Prometheus exporter | `0.0.0.0:8889` (metric namespace: `kwall_otel`) |
| Health check extension | `0.0.0.0:13133` |
| Memory limiter | `512 MiB` limit, `128 MiB` spike limit, checked every `1s` |
| Batch processor | `5s` timeout, `512` items per batch |

- **Traces:** `otlp` → `memory_limiter`, `batch` → `debug`
- **Metrics:** `otlp` → `memory_limiter`, `batch` → `prometheus`
- **Logs:** `otlp` → `memory_limiter`, `batch` → `debug`

---

## 4. Prometheus Operator & Alertmanager

All monitoring manifests live under `infrastructure/monitoring/kwall-prometheus-operator/`:
- `prometheus/prometheus.yaml` — Prometheus instance configuration
- `alertmanager/alertmanager.yaml` & `alertmanager/alertmanager-config.yaml` — alerting routing
- `prometheusrules/kwall-rules.yaml` — recording and alerting rules
- `servicemonitors/kwall-api-monitor.yaml` & `servicemonitors/kwall-otel-monitor.yaml` — scrape configs for `kwall-api` and `kwall-otel`
- `podmonitors/kwall-agent-monitor.yaml` — scrape config for `kwall-agent` pods

---

## 5. Envoy Gateway & Network Isolation

Ingress and east-west traffic rules live under `infrastructure/gateway/`:
- `envoy-gateway/`: `gatewayclass.yaml`, `gateway.yaml`, `envoyproxy.yaml`, `httproutes.yaml`, `grpcroutes.yaml`, `backend-tls-policy.yaml`, `client-traffic-policy.yaml`, `security-policies.yaml`, `traffic-policies.yaml`
- `tls/cluster-issuer.yaml` — cert-manager TLS issuer
- `network-policies/`: `default-deny.yaml` (block everything by default) and `allow-kwall-traffic.yaml` (explicitly allow required flows)

---

## 6. Installing on Kubernetes with Helm

The Helm chart lives at `deployments/kwall-helm` (chart version `1.0.0`, app version `1.0.0`).

```bash
# Check chart templates before installing
helm lint ./deployments/kwall-helm

# Install or upgrade in the kwall-system namespace
helm upgrade --install kwall ./deployments/kwall-helm \
  --namespace kwall-system \
  --create-namespace
```

### Notable Defaults (`values.yaml`)

| Setting | Default Value |
|---|---|
| Namespace | `kwall-system` |
| Image registry / tag | `ghcr.io/kwall` / `0.1.0` |
| `kwall-server` | `2` replicas, gRPC port `9091` |
| `kwall-api` | `2` replicas, HTTP port `8080`, metrics port `9090` |
| `kwall-secobs` | `2` replicas, port `8080` |
| Gateway host | `app.kwall.io` (`kwall-gateway`) |
| Database | `kwall-db:5432`, database `kwall` |
| OTel endpoint | `http://kwall-otel.kwall-monitoring.svc.cluster.local:4318` |
| Operator | `2` replicas with leader election enabled; all 8 controllers enabled |
| Agent | DaemonSet with `xdp`, `tc`, `kprobes`, `tracepoints`, and `cgroup` enabled |
| CRDs & ServiceMonitor | Installed/enabled by default |

---

## 7. Running on a Standalone Linux Server

You do not need Kubernetes to try or run kWALL:

```bash
# 1. Inspect kernel version, BTF, and BPF LSM support (no root needed)
cargo run -p kwall-cli -- preflight

# 2. Start the API locally at http://127.0.0.1:8080
cargo run -p kwall-api

# 3. Build the node agent (requires CAP_BPF, CAP_NET_ADMIN, CAP_PERFMON, CAP_SYS_RESOURCE to attach eBPF)
cargo build --release -p kwall-agent
```

---

## Related Reading
- [Documentation Index](../docs.md)
- [Database Guide (`kwall-db`)](./database.md)
- [Crates, Operator & Dashboard Reference](../architecture/crates-and-operator.md)
- [Security Architecture](../security/security.md)
