-- Targeted PostgreSQL indexes for kWALL:
--   1. HASH indexes for pure equality lookups (smaller & O(1) probe).
--   2. Covering B-tree indexes (INCLUDE) for index-only scans (avoid heap fetches).
--   3. Partial indexes to exclude inactive/resolved rows.
--   4. GIN (jsonb_path_ops) for compact JSONB containment queries.
--   5. BRIN indexes for append-only time-ordered tables.

-- Drop older basic indexes if re-running against an existing database.
DROP INDEX IF EXISTS idx_kwall_agents_host_id;
DROP INDEX IF EXISTS idx_kwall_alerts_payload_gin;
DROP INDEX IF EXISTS idx_kwall_iocs_kind_value;

-- 1. HASH indexes (exact equality only)
CREATE INDEX IF NOT EXISTS idx_kwall_agents_host_hash
    ON kwall_agents USING HASH (host_id);

CREATE INDEX IF NOT EXISTS idx_kwall_firewall_policy_hash
    ON kwall_firewall_rules USING HASH (policy_id);

CREATE INDEX IF NOT EXISTS idx_kwall_alerts_category_hash
    ON kwall_alerts USING HASH (category);

-- 2. Covering B-tree indexes (index-only scans for specific column projections)
CREATE INDEX IF NOT EXISTS idx_kwall_agents_last_seen
    ON kwall_agents (last_seen_ns DESC)
    INCLUDE (agent_id, host_id, version, healthy);

CREATE INDEX IF NOT EXISTS idx_kwall_alerts_severity_ts
    ON kwall_alerts (severity, timestamp_ns DESC)
    INCLUDE (event_id, host_id, category, summary);

CREATE INDEX IF NOT EXISTS idx_kwall_alerts_host_ts
    ON kwall_alerts (host_id, timestamp_ns DESC)
    INCLUDE (event_id, category, severity, summary);

CREATE INDEX IF NOT EXISTS idx_kwall_iocs_kind_value_cov
    ON kwall_threat_intel_iocs (kind, lower(value))
    INCLUDE (confidence, mitre_technique, source);

-- 3. Partial indexes (keep index footprint small for hot active subsets)
CREATE INDEX IF NOT EXISTS idx_kwall_firewall_active_priority
    ON kwall_firewall_rules (direction, priority)
    INCLUDE (rule_id, policy_id, protocol, cidr, port_start, port_end, action)
    WHERE enabled = TRUE;

CREATE INDEX IF NOT EXISTS idx_kwall_incidents_active_status
    ON kwall_incidents (status, updated_at_ns DESC)
    INCLUDE (incident_id, title, severity, dedup_key)
    WHERE status IN ('open', 'triaging', 'contained');

CREATE INDEX IF NOT EXISTS idx_kwall_policies_enabled
    ON kwall_policies (policy_id, updated_at_ns DESC)
    INCLUDE (name, enforcement, version)
    WHERE enabled = TRUE;

-- 4. Compact GIN index for JSONB containment (@>) queries
CREATE INDEX IF NOT EXISTS idx_kwall_alerts_payload_gin
    ON kwall_alerts USING GIN (payload_json jsonb_path_ops);

-- 5. BRIN indexes for append-only monotonic timestamp scans
CREATE INDEX IF NOT EXISTS idx_kwall_alerts_ts_brin
    ON kwall_alerts USING BRIN (timestamp_ns)
    WITH (pages_per_range = 32);

CREATE INDEX IF NOT EXISTS idx_kwall_audit_ts_brin
    ON kwall_audit_records USING BRIN (timestamp_ns)
    WITH (pages_per_range = 32);
