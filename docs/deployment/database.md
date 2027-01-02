# Database Guide (`kwall-db` — PostgreSQL 17)

`kwall-db` stores kWALL's **operational state**—things like registered agents, policies, firewall rules, active alerts, incidents, SOAR playbooks, threat-intel IOCs, RBAC roles/users, and audit records.

High-volume time-series metrics and raw logs are intentionally kept **out** of PostgreSQL and routed to Prometheus/TSDB and object storage instead.

---

## 1. Initialization Scripts (`001`–`014`)

When the `kwall-db` container starts for the first time, `deployments/docker/Dockerfile.db` copies all SQL files from `kwall-db/` into `/docker-entrypoint-initdb.d/`, so PostgreSQL runs them in order:

| File | What It Does |
|---|---|
| `001_schema.sql` | Creates the core operational tables with foreign-key and `CHECK` constraints (RBAC-only; no ABAC). |
| `002_indexes.sql` | Adds targeted indexes tuned for equality lookups, index-only scans, hot active rows, JSONB search, and time-ordered scans. |
| `003_seed_rbac.sql` | Seeds the four RBAC roles (`viewer`, `analyst`, `operator`, `admin`) matching `kwall-common::Role::allows`. Values can be overridden with `psql -v key=val`. |
| `004_queries_and_joins.sql` | Provides safe query and JOIN examples that avoid N+1 queries and `SELECT *` in favor of explicit columns and keyset pagination. |
| `005_transactions_and_tuning.sql` | Sets defensive database guardrails (such as `lock_timeout = '3s'`) and shows atomic single-round-trip upserts. |
| `006_seed_policies.sql` | Seeds baseline security policies (`audit` mode by default) and L3/L4 firewall rules. |
| `007_seed_soar_playbooks.sql` | Seeds baseline SOAR playbooks with `automatic_blocking = FALSE` (dry-run safe). |
| `008_seed_threat_intel.sql` | Seeds example Threat Intelligence IOCs using safe RFC 5737 / `.example` values. |
| `009_seed_agents_and_users.sql` | Seeds sample node agents and RBAC user principals. |
| `010_seed_alerts_and_incidents.sql` | Seeds sample security alerts, correlated XDR incidents, and audit entries. |
| `011_seed_runtime_and_ebpf.sql` | Seeds runtime, kernel, container, and eBPF observability records. |
| `012_seed_network_and_dns_threats.sql` | Seeds IPv6/egress firewall rules, DNS and lateral-movement alerts, additional IOCs, and audit records. |
| `013_module_items_and_constraints.sql` | Adds `kwall_module_items` (CRUD parity with `/api/v1/{module}/items`), `chk_kwall_firewall_port_order` (`port_end >= port_start`), `uq_kwall_iocs_kind_lower_value`, `trg_kwall_audit_immutable` (blocks `UPDATE`/`DELETE` on `kwall_audit_records`), and `fn_upsert_module_item`. |
| `014_verify_and_analyze.sql` | Refreshes `ANALYZE` statistics across all tables after seeding and asserts RBAC role count (`4`) and firewall port ordering. |

---

## 2. Tables Overview (`001_schema.sql`)

| Table | Primary Key | What It Stores |
|---|---|---|
| `kwall_agents` | `agent_id` | Registered node agents, health state, version, and last-seen timestamp. |
| `kwall_policies` | `policy_id` | Security policies (`audit` or `enforce`), JSONB body, enabled flag, and version. |
| `kwall_firewall_rules` | `rule_id` | Firewall rules linked to `kwall_policies` (`ON DELETE SET NULL`), with direction, protocol, CIDR, port range `0..65535`, and action checks. |
| `kwall_alerts` | `event_id` | Security alerts with severity validation and flexible `payload_json` metadata. |
| `kwall_incidents` | `incident_id` | XDR incidents with a unique `dedup_key` and lifecycle status (`open`, `triaging`, `contained`, `resolved`). |
| `kwall_soar_playbooks` | `playbook_id` | Response playbooks (`automatic_blocking` defaults to `FALSE`). |
| `kwall_threat_intel_iocs` | `ioc_id` | Unique `(kind, value)` IOCs (`ip`, `domain`, `sha256`) with `0..100` confidence scores and optional MITRE technique. |
| `kwall_rbac_roles` | `role_name` | The four allowed RBAC roles and their permission arrays. |
| `kwall_rbac_users` | `subject` | User principals assigned to a valid role in `kwall_rbac_roles`. |
| `kwall_audit_records` | `record_id` | Append-only audit trail protected by `trg_kwall_audit_immutable` (blocks `UPDATE` and `DELETE`). |
| `kwall_module_items` | `id` | Generic mutable resource items backing `/api/v1/{module}/items` CRUD endpoints across the 16 canonical modules. |

---

## 3. Why Each Index Exists (`002_indexes.sql`)

Rather than using generic B-tree indexes everywhere, `kwall-db` matches each index type to how the data is actually queried:

1. **HASH indexes** for fast exact-match (`=`) lookups:
   - `idx_kwall_agents_host_hash`, `idx_kwall_firewall_policy_hash`, `idx_kwall_alerts_category_hash`
2. **Covering B-tree indexes (`INCLUDE`)** so PostgreSQL can answer queries straight from the index without touching the table heap:
   - `idx_kwall_agents_last_seen`, `idx_kwall_alerts_severity_ts`, `idx_kwall_alerts_host_ts`, `idx_kwall_iocs_kind_value_cov` (using `lower(value)` for case-insensitive lookups)
3. **Partial indexes** that stay small by only indexing active rows:
   - `idx_kwall_firewall_active_priority` (`WHERE enabled = TRUE`)
   - `idx_kwall_incidents_active_status` (`WHERE status IN ('open', 'triaging', 'contained')`)
   - `idx_kwall_policies_enabled` (`WHERE enabled = TRUE`)
   - `idx_kwall_module_items_active` (`(module, id) INCLUDE (name, version) WHERE enabled = TRUE`)
4. **Compact GIN index (`jsonb_path_ops`)** for fast JSONB containment (`@>`) filtering:
   - `idx_kwall_alerts_payload_gin`
5. **BRIN indexes** (`pages_per_range = 32`) for tiny, efficient range scans on append-only time-ordered tables:
   - `idx_kwall_alerts_ts_brin`, `idx_kwall_audit_ts_brin`
6. **Unique functional index** for case-insensitive IOC deduplication (`013_module_items_and_constraints.sql`):
   - `uq_kwall_iocs_kind_lower_value` (`(kind, lower(value))`)

---

## Related Reading
- [Deployment Guide](./deployment.md) — building and running `kwall-db` with Docker and Helm
- [Security Architecture](../security/security.md) — RBAC rules enforced at the database level
