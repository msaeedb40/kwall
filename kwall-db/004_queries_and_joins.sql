-- N+1 prevention, explicit-column projections, keyset pagination, and JOIN helpers.
-- Rule: Never use `SELECT *`; always project only required columns with bounded LIMIT.

-- Single-query JOIN: active firewall rules with their owning policy metadata (no N+1).
CREATE OR REPLACE VIEW v_active_firewall_rules AS
SELECT
    r.rule_id,
    r.name AS rule_name,
    r.priority,
    r.direction,
    r.protocol,
    r.cidr,
    r.port_start,
    r.port_end,
    r.action,
    r.policy_id,
    p.name AS policy_name,
    p.enforcement AS policy_enforcement,
    p.version AS policy_version,
    r.updated_at_ns
FROM kwall_firewall_rules r
LEFT JOIN kwall_policies p
    ON p.policy_id = r.policy_id
WHERE r.enabled = TRUE
  AND (p.policy_id IS NULL OR p.enabled = TRUE)
ORDER BY r.direction ASC, r.priority ASC;

-- Single-query JOIN: users resolved with their RBAC permissions (no per-user role query).
CREATE OR REPLACE VIEW v_rbac_user_permissions AS
SELECT
    u.subject,
    u.display_name,
    u.role_name,
    r.permissions,
    u.enabled
FROM kwall_rbac_users u
INNER JOIN kwall_rbac_roles r
    ON r.role_name = u.role_name
WHERE u.enabled = TRUE;

-- Keyset-paginated alert query (avoids slow OFFSET scans & full-table reads).
CREATE OR REPLACE FUNCTION fn_list_alerts_page(
    p_severity      TEXT,
    p_before_ts_ns  BIGINT,
    p_limit         INTEGER DEFAULT 100
)
RETURNS TABLE (
    event_id        TEXT,
    host_id         TEXT,
    category        TEXT,
    severity        TEXT,
    summary         TEXT,
    timestamp_ns    BIGINT
)
LANGUAGE sql
STABLE
AS $$
    SELECT
        a.event_id,
        a.host_id,
        a.category,
        a.severity,
        a.summary,
        a.timestamp_ns
    FROM kwall_alerts a
    WHERE a.severity = p_severity
      AND a.timestamp_ns < p_before_ts_ns
    ORDER BY a.timestamp_ns DESC
    LIMIT LEAST(GREATEST(p_limit, 1), 500);
$$;

-- Batch IOC lookup using ANY($1::text[]) to eliminate N+1 per-indicator round trips.
CREATE OR REPLACE FUNCTION fn_lookup_iocs_batch(
    p_kind      TEXT,
    p_values    TEXT[]
)
RETURNS TABLE (
    kind            TEXT,
    value           TEXT,
    confidence      INTEGER,
    mitre_technique TEXT,
    source          TEXT
)
LANGUAGE sql
STABLE
AS $$
    SELECT
        i.kind,
        i.value,
        i.confidence,
        i.mitre_technique,
        i.source
    FROM kwall_threat_intel_iocs i
    WHERE i.kind = p_kind
      AND lower(i.value) = ANY (
          SELECT lower(v) FROM unnest(p_values) AS v
      );
$$;

-- Batch host summary via single JOIN/aggregation (no N+1 per-agent alert counts).
CREATE OR REPLACE FUNCTION fn_list_agents_with_alert_counts(
    p_since_ns  BIGINT,
    p_limit     INTEGER DEFAULT 200
)
RETURNS TABLE (
    agent_id        TEXT,
    host_id         TEXT,
    version         TEXT,
    healthy         BOOLEAN,
    last_seen_ns    BIGINT,
    recent_alerts   BIGINT
)
LANGUAGE sql
STABLE
AS $$
    SELECT
        ag.agent_id,
        ag.host_id,
        ag.version,
        ag.healthy,
        ag.last_seen_ns,
        COALESCE(al.cnt, 0) AS recent_alerts
    FROM kwall_agents ag
    LEFT JOIN LATERAL (
        SELECT COUNT(*) AS cnt
        FROM kwall_alerts a
        WHERE a.host_id = ag.host_id
          AND a.timestamp_ns >= p_since_ns
    ) al ON TRUE
    ORDER BY ag.last_seen_ns DESC
    LIMIT LEAST(GREATEST(p_limit, 1), 1000);
$$;
