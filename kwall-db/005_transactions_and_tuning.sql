-- Transaction safety, bounded timeouts, and atomic single-round-trip upserts.

-- Protect the database from runaway queries and stuck idle transactions.
ALTER DATABASE kwall SET lock_timeout = '3s';
ALTER DATABASE kwall SET statement_timeout = '10s';
ALTER DATABASE kwall SET idle_in_transaction_session_timeout = '15s';

-- Atomic agent heartbeat upsert (avoids SELECT-then-INSERT/UPDATE race & extra round-trip).
CREATE OR REPLACE FUNCTION fn_upsert_agent(
    p_agent_id      TEXT,
    p_host_id       TEXT,
    p_version       TEXT,
    p_healthy       BOOLEAN,
    p_last_seen_ns  BIGINT
)
RETURNS VOID
LANGUAGE sql
AS $$
    INSERT INTO kwall_agents (agent_id, host_id, version, healthy, last_seen_ns)
    VALUES (p_agent_id, p_host_id, p_version, p_healthy, p_last_seen_ns)
    ON CONFLICT (agent_id) DO UPDATE
    SET host_id      = EXCLUDED.host_id,
        version      = EXCLUDED.version,
        healthy      = EXCLUDED.healthy,
        last_seen_ns = EXCLUDED.last_seen_ns
    WHERE kwall_agents.last_seen_ns <= EXCLUDED.last_seen_ns;
$$;

-- Atomic XDR incident deduplication & severity escalation inside a single statement.
CREATE OR REPLACE FUNCTION fn_upsert_incident(
    p_incident_id   TEXT,
    p_title         TEXT,
    p_severity      TEXT,
    p_dedup_key     TEXT,
    p_now_ns        BIGINT
)
RETURNS TABLE (
    incident_id     TEXT,
    status          TEXT,
    severity        TEXT,
    updated_at_ns   BIGINT
)
LANGUAGE sql
AS $$
    WITH ranked AS (
        SELECT
            v.sev,
            v.ord
        FROM (VALUES
            ('trace', 0),
            ('info', 1),
            ('low', 2),
            ('medium', 3),
            ('high', 4),
            ('critical', 5)
        ) AS v(sev, ord)
    )
    INSERT INTO kwall_incidents (
        incident_id, title, severity, status, dedup_key, created_at_ns, updated_at_ns
    )
    VALUES (
        p_incident_id, p_title, p_severity, 'open', p_dedup_key, p_now_ns, p_now_ns
    )
    ON CONFLICT (dedup_key) DO UPDATE
    SET severity = CASE
            WHEN (SELECT ord FROM ranked WHERE sev = EXCLUDED.severity)
               > (SELECT ord FROM ranked WHERE sev = kwall_incidents.severity)
            THEN EXCLUDED.severity
            ELSE kwall_incidents.severity
        END,
        updated_at_ns = EXCLUDED.updated_at_ns
    RETURNING
        kwall_incidents.incident_id,
        kwall_incidents.status,
        kwall_incidents.severity,
        kwall_incidents.updated_at_ns;
$$;

-- Atomic policy update with optimistic concurrency check (prevents lost updates).
CREATE OR REPLACE FUNCTION fn_update_policy_optimistic(
    p_policy_id         TEXT,
    p_expected_version  INTEGER,
    p_name              TEXT,
    p_enabled           BOOLEAN,
    p_body_json         JSONB,
    p_updated_at_ns     BIGINT
)
RETURNS TABLE (
    policy_id       TEXT,
    version         INTEGER,
    updated_at_ns   BIGINT
)
LANGUAGE sql
AS $$
    UPDATE kwall_policies
    SET name          = p_name,
        enabled       = p_enabled,
        body_json     = p_body_json,
        version       = version + 1,
        updated_at_ns = p_updated_at_ns
    WHERE policy_id = p_policy_id
      AND version = p_expected_version
    RETURNING policy_id, version, updated_at_ns;
$$;

-- Refresh planner statistics after initial schema/seed creation.
ANALYZE kwall_agents, kwall_policies, kwall_firewall_rules, kwall_alerts,
        kwall_incidents, kwall_threat_intel_iocs, kwall_rbac_roles, kwall_audit_records;
