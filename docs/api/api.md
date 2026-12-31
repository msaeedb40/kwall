# API Guide

`kwall-api` is kWALL's REST and WebSocket gateway built with Rust and Axum. By default it listens on **`http://127.0.0.1:8080`**, and during local UI development `kwall-secobs/proxy.conf.json` proxies `/api`, `/healthz`, and `/ws` directly to it.

For tooling, code generation, or exact JSON schemas, use the machine-readable [OpenAPI 3.1.0 specification](./openapi.yaml). The canonical route lists in code live in `crates/kwall-api/src/openapi/mod.rs` and `crates/kwall-api/src/websocket/mod.rs`.

---

## 1. Health & Metrics

| Method | Path | What It Returns |
|---|---|---|
| `GET` | `/healthz` | Service health JSON, e.g. `{"service":"kwall-api","healthy":true}` |
| `GET` | `/metrics` | Prometheus metrics in text format (`kwall_api_up 1`) |

---

## 2. Module Status Endpoints (16 Routes)

Each kWALL module exposes a `GET` endpoint returning its readiness status (`module`, `status`, and `api_version`):

- `/api/v1/dashboard`
- `/api/v1/security`
- `/api/v1/network`
- `/api/v1/firewall`
- `/api/v1/threats`
- `/api/v1/runtime`
- `/api/v1/flows`
- `/api/v1/observability`
- `/api/v1/metrics`
- `/api/v1/logs`
- `/api/v1/events`
- `/api/v1/kubernetes`
- `/api/v1/xdr`
- `/api/v1/incidents`
- `/api/v1/threat-intel`
- `/api/v1/soar`

---

## 3. Managing Module Resources (RBAC-Gated CRUD)

Any module (`{module}`) supports creating, reading, updating, and deleting resource items. Read operations are open to viewers; any change requires the **`manage_policies`** permission (`operator` or `admin`). Request bodies are capped at **64 KiB**.

| Method | Path | Required Permission | Behavior |
|---|---|---|---|
| `GET` | `/api/v1/{module}/items` | `read_telemetry` | Returns all items for `{module}` |
| `POST` | `/api/v1/{module}/items` | `manage_policies` | Creates a new item (`201 Created`) |
| `GET` | `/api/v1/{module}/items/{id}` | `read_telemetry` | Returns a single item, or `404 Not Found` |
| `PUT` | `/api/v1/{module}/items/{id}` | `manage_policies` | Updates `name`/`enabled` and increments `version` |
| `DELETE` | `/api/v1/{module}/items/{id}` | `manage_policies` | Removes the item (`204 No Content`), or `404 Not Found` |

> **Development vs. Production Storage:** In-memory storage (`Arc<Mutex<BTreeMap<...>>>`) is used in `ApiState` for fast local runs and unit tests. Production deployments persist operational state in PostgreSQL 17 (`kwall-db`).

---

## 4. Real-Time WebSocket Channels (9 Streams)

The dashboard can subscribe to live updates on these WebSocket paths:

- `/ws/v1/security`
- `/ws/v1/network`
- `/ws/v1/flows`
- `/ws/v1/metrics`
- `/ws/v1/logs`
- `/ws/v1/events`
- `/ws/v1/threats`
- `/ws/v1/xdr`
- `/ws/v1/agents`

---

## 5. Headers, Roles & CORS

| Header | Purpose |
|---|---|
| `X-Kwall-Role` | Caller's RBAC role (`viewer`, `analyst`, `operator`, `admin`). Missing or unknown values safely default to **`viewer`**. |
| `X-XSRF-TOKEN` | Anti-CSRF token header allowed on credentialed browser requests. |
| `X-Request-Id` | Request correlation ID accepted from clients and exposed in responses. |

### Role Permissions at a Glance

| Permission | Viewer | Analyst | Operator | Admin |
|---|:---:|:---:|:---:|:---:|
| `read_telemetry` | Yes | Yes | Yes | Yes |
| `read_security_events` | — | Yes | Yes | Yes |
| `manage_incidents` | — | Yes | Yes | Yes |
| `manage_policies` | — | — | Yes | Yes |
| `execute_response` | — | — | Yes | Yes |
| `manage_cluster` | — | — | — | Yes |

### Allowed Browser Origins (CORS)
Only `http://localhost:4200` and `https://app.kwall.io` are allowed. Wildcard (`*`) origins are never used because credentialed requests are enabled.

---

## 6. Quick Examples

```bash
# Check if kwall-api is running
curl -s http://127.0.0.1:8080/healthz

# Create a firewall rule item as an operator (succeeds with 201 Created)
curl -s -X POST http://127.0.0.1:8080/api/v1/firewall/items \
  -H 'Content-Type: application/json' \
  -H 'X-Kwall-Role: operator' \
  -d '{"name":"block-temp-egress","enabled":true}'

# Try the same mutation as a viewer (blocked with 403 Forbidden)
curl -i -X POST http://127.0.0.1:8080/api/v1/firewall/items \
  -H 'Content-Type: application/json' \
  -H 'X-Kwall-Role: viewer' \
  -d '{"name":"should-fail"}'
```
