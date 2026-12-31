-- Seed kWALL RBAC role matrix (RBAC-only; ABAC is intentionally excluded).
-- Matches `kwall-common::Role::allows`. Override any value with `psql -v key=val`.

\set role_viewer          'viewer'
\set perms_viewer         '["read_telemetry"]'
\set role_analyst         'analyst'
\set perms_analyst        '["read_telemetry", "read_security_events", "manage_incidents"]'
\set role_operator        'operator'
\set perms_operator       '["read_telemetry", "read_security_events", "manage_policies", "manage_incidents", "execute_response"]'
\set role_admin           'admin'
\set perms_admin          '["read_telemetry", "read_security_events", "manage_policies", "manage_incidents", "execute_response", "manage_cluster"]'

INSERT INTO kwall_rbac_roles (role_name, permissions)
VALUES
    (:'role_viewer',   :'perms_viewer'::jsonb),
    (:'role_analyst',  :'perms_analyst'::jsonb),
    (:'role_operator', :'perms_operator'::jsonb),
    (:'role_admin',    :'perms_admin'::jsonb)
ON CONFLICT (role_name) DO UPDATE
    SET permissions = EXCLUDED.permissions;
