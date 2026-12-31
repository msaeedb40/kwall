-- Phase 2 baseline PostgreSQL schema for kWALL operational state.
-- High-volume metrics and raw telemetry belong in TSDB / object storage, not here.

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
    body_json       JSONB NOT NULL,
    updated_at_ns   BIGINT NOT NULL
);

CREATE TABLE IF NOT EXISTS kwall_alerts (
    event_id        TEXT PRIMARY KEY,
    host_id         TEXT NOT NULL,
    category        TEXT NOT NULL,
    severity        TEXT NOT NULL,
    summary         TEXT NOT NULL,
    timestamp_ns    BIGINT NOT NULL,
    payload_json    JSONB NOT NULL
);

CREATE TABLE IF NOT EXISTS kwall_incidents (
    incident_id     TEXT PRIMARY KEY,
    title           TEXT NOT NULL,
    severity        TEXT NOT NULL,
    status          TEXT NOT NULL CHECK (status IN ('open', 'triaging', 'contained', 'resolved')),
    created_at_ns   BIGINT NOT NULL,
    updated_at_ns   BIGINT NOT NULL
);

CREATE TABLE IF NOT EXISTS kwall_audit_records (
    record_id       TEXT PRIMARY KEY,
    actor_role      TEXT NOT NULL,
    action          TEXT NOT NULL,
    target          TEXT NOT NULL,
    allowed         BOOLEAN NOT NULL,
    timestamp_ns    BIGINT NOT NULL
);
