-- kWALL PostgreSQL operational state schema.
-- Note: High-volume telemetry/metrics belong in Prometheus/TSDB & object storage, not here.
-- Authorization model: RBAC only (no ABAC).

CREATE TABLE IF NOT EXISTS kwall_agents (
    agent_id        TEXT PRIMARY KEY,
    host_id         TEXT NOT NULL,
    version         TEXT NOT NULL,
    healthy         BOOLEAN NOT NULL DEFAULT TRUE,
    last_seen_ns    BIGINT NOT NULL
);

CREATE TABLE IF NOT EXISTS kwall_policies (
    policy_id       TEXT PRIMARY KEY,
    name            TEXT NOT NULL,
    enforcement     TEXT NOT NULL CHECK (enforcement IN ('audit', 'enforce')),
    enabled         BOOLEAN NOT NULL DEFAULT TRUE,
    version         INTEGER NOT NULL DEFAULT 1,
    body_json       JSONB NOT NULL DEFAULT '{}'::jsonb,
    updated_at_ns   BIGINT NOT NULL
);

CREATE TABLE IF NOT EXISTS kwall_firewall_rules (
    rule_id         TEXT PRIMARY KEY,
    policy_id       TEXT REFERENCES kwall_policies(policy_id) ON DELETE SET NULL,
    name            TEXT NOT NULL,
    priority        INTEGER NOT NULL DEFAULT 100,
    direction       TEXT NOT NULL CHECK (direction IN ('ingress', 'egress')),
    protocol        TEXT NOT NULL CHECK (protocol IN ('tcp', 'udp', 'icmp', 'any')),
    cidr            TEXT NOT NULL,
    port_start      INTEGER NOT NULL CHECK (port_start BETWEEN 0 AND 65535),
    port_end        INTEGER NOT NULL CHECK (port_end BETWEEN 0 AND 65535),
    action          TEXT NOT NULL CHECK (action IN ('allow', 'audit', 'alert', 'drop', 'deny')),
    enabled         BOOLEAN NOT NULL DEFAULT TRUE,
    version         INTEGER NOT NULL DEFAULT 1,
    updated_at_ns   BIGINT NOT NULL
);

CREATE TABLE IF NOT EXISTS kwall_alerts (
    event_id        TEXT PRIMARY KEY,
    host_id         TEXT NOT NULL,
    category        TEXT NOT NULL,
    severity        TEXT NOT NULL CHECK (severity IN ('trace', 'info', 'low', 'medium', 'high', 'critical')),
    summary         TEXT NOT NULL,
    timestamp_ns    BIGINT NOT NULL,
    payload_json    JSONB NOT NULL DEFAULT '{}'::jsonb
);

CREATE TABLE IF NOT EXISTS kwall_incidents (
    incident_id     TEXT PRIMARY KEY,
    title           TEXT NOT NULL,
    severity        TEXT NOT NULL CHECK (severity IN ('trace', 'info', 'low', 'medium', 'high', 'critical')),
    status          TEXT NOT NULL CHECK (status IN ('open', 'triaging', 'contained', 'resolved')),
    dedup_key       TEXT UNIQUE,
    created_at_ns   BIGINT NOT NULL,
    updated_at_ns   BIGINT NOT NULL
);

CREATE TABLE IF NOT EXISTS kwall_soar_playbooks (
    playbook_id         TEXT PRIMARY KEY,
    name                TEXT NOT NULL,
    actions_json        JSONB NOT NULL DEFAULT '[]'::jsonb,
    automatic_blocking  BOOLEAN NOT NULL DEFAULT FALSE,
    enabled             BOOLEAN NOT NULL DEFAULT TRUE,
    updated_at_ns       BIGINT NOT NULL
);

CREATE TABLE IF NOT EXISTS kwall_threat_intel_iocs (
    ioc_id          TEXT PRIMARY KEY,
    kind            TEXT NOT NULL CHECK (kind IN ('ip', 'domain', 'sha256')),
    value           TEXT NOT NULL,
    confidence      INTEGER NOT NULL CHECK (confidence BETWEEN 0 AND 100),
    mitre_technique TEXT,
    source          TEXT NOT NULL,
    updated_at_ns   BIGINT NOT NULL,
    UNIQUE (kind, value)
);

CREATE TABLE IF NOT EXISTS kwall_rbac_roles (
    role_name       TEXT PRIMARY KEY CHECK (role_name IN ('viewer', 'analyst', 'operator', 'admin')),
    permissions     JSONB NOT NULL DEFAULT '[]'::jsonb
);

CREATE TABLE IF NOT EXISTS kwall_rbac_users (
    subject         TEXT PRIMARY KEY,
    display_name    TEXT NOT NULL,
    role_name       TEXT NOT NULL REFERENCES kwall_rbac_roles(role_name),
    enabled         BOOLEAN NOT NULL DEFAULT TRUE,
    updated_at_ns   BIGINT NOT NULL
);

CREATE TABLE IF NOT EXISTS kwall_audit_records (
    record_id       TEXT PRIMARY KEY,
    actor_role      TEXT NOT NULL CHECK (actor_role IN ('viewer', 'analyst', 'operator', 'admin')),
    action          TEXT NOT NULL,
    target          TEXT NOT NULL,
    allowed         BOOLEAN NOT NULL,
    timestamp_ns    BIGINT NOT NULL
);
