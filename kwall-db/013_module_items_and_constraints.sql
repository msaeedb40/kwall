-- kWALL schema hardening & CRUD parity migration (013).
-- Adds:
--   1. kwall_module_items matching kwall-api /api/v1/{module}/items DTOs.
--   2. chk_kwall_firewall_port_order enforcing port_end >= port_start.
--   3. uq_kwall_iocs_kind_lower_value enforcing case-insensitive IOC uniqueness.
--   4. trg_kwall_audit_immutable blocking UPDATE/DELETE on kwall_audit_records.
--   5. fn_upsert_module_item atomic single-round-trip helper.

-- 1. Generic module items table mirroring kwall-api::dto::ResourceItem
CREATE TABLE IF NOT EXISTS kwall_module_items (
    id              TEXT PRIMARY KEY,
    module          TEXT NOT NULL CHECK (module IN (
                        'dashboard', 'security', 'network', 'firewall',
                        'threats', 'runtime', 'flows', 'observability',
                        'metrics', 'logs', 'events', 'kubernetes',
                        'xdr', 'incidents', 'threat-intel', 'soar'
                    )),
    name            TEXT NOT NULL CHECK (length(btrim(name)) > 0),
    enabled         BOOLEAN NOT NULL DEFAULT TRUE,
    version         INTEGER NOT NULL DEFAULT 1 CHECK (version >= 1),
    updated_at_ns   BIGINT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_kwall_module_items_active
    ON kwall_module_items (module, id)
    INCLUDE (name, version)
    WHERE enabled = TRUE;

-- 2. Enforce valid firewall port range ordering (port_end >= port_start)
DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1
        FROM pg_constraint
        WHERE conname = 'chk_kwall_firewall_port_order'
          AND conrelid = 'kwall_firewall_rules'::regclass
    ) THEN
        ALTER TABLE kwall_firewall_rules
            ADD CONSTRAINT chk_kwall_firewall_port_order
            CHECK (port_end >= port_start);
    END IF;
END;
$$;

-- 3. Case-insensitive uniqueness on threat intel IOCs
CREATE UNIQUE INDEX IF NOT EXISTS uq_kwall_iocs_kind_lower_value
    ON kwall_threat_intel_iocs (kind, lower(value));

-- 4. Append-only immutability trigger on kwall_audit_records
CREATE OR REPLACE FUNCTION fn_prevent_audit_mutation()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
    RAISE EXCEPTION 'kwall_audit_records is append-only; % is not permitted', TG_OP
        USING ERRCODE = 'integrity_constraint_violation';
END;
$$;

DROP TRIGGER IF EXISTS trg_kwall_audit_immutable ON kwall_audit_records;

CREATE TRIGGER trg_kwall_audit_immutable
    BEFORE UPDATE OR DELETE ON kwall_audit_records
    FOR EACH ROW
    EXECUTE FUNCTION fn_prevent_audit_mutation();

-- 5. Atomic module item upsert (single round-trip, increments version on update)
CREATE OR REPLACE FUNCTION fn_upsert_module_item(
    p_id            TEXT,
    p_module        TEXT,
    p_name          TEXT,
    p_enabled       BOOLEAN,
    p_updated_at_ns BIGINT
)
RETURNS TABLE (
    id              TEXT,
    module          TEXT,
    name            TEXT,
    enabled         BOOLEAN,
    version         INTEGER,
    updated_at_ns   BIGINT
)
LANGUAGE sql
AS $$
    INSERT INTO kwall_module_items (id, module, name, enabled, version, updated_at_ns)
    VALUES (p_id, p_module, btrim(p_name), p_enabled, 1, p_updated_at_ns)
    ON CONFLICT (id) DO UPDATE
    SET name          = EXCLUDED.name,
        enabled       = EXCLUDED.enabled,
        version       = kwall_module_items.version + 1,
        updated_at_ns = EXCLUDED.updated_at_ns
    RETURNING
        kwall_module_items.id,
        kwall_module_items.module,
        kwall_module_items.name,
        kwall_module_items.enabled,
        kwall_module_items.version,
        kwall_module_items.updated_at_ns;
$$;
