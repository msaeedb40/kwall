-- Seed node agents and RBAC user principals using psql variables (RBAC-only; no ABAC).

\set agent_version       '0.1.0'
\set users_ts_ns         1735640000000000000

\set agent_cp_id         'agent-cp-01'
\set agent_cp_host       'k8s-cp-01'
\set agent_cp_healthy    TRUE
\set agent_cp_ts         1735643600000000000

\set agent_w1_id         'agent-worker-01'
\set agent_w1_host       'k8s-worker-01'
\set agent_w1_healthy    TRUE
\set agent_w1_ts         1735643595000000000

\set agent_w2_id         'agent-worker-02'
\set agent_w2_host       'k8s-worker-02'
\set agent_w2_healthy    TRUE
\set agent_w2_ts         1735643590000000000

\set agent_edge_id       'agent-edge-01'
\set agent_edge_host     'linux-edge-01'
\set agent_edge_healthy  FALSE
\set agent_edge_ts       1735643200000000000

\set usr_viewer_sub      'usr-viewer-01'
\set usr_viewer_name     'SecOps Viewer'
\set usr_viewer_role     'viewer'

\set usr_analyst_sub     'usr-analyst-01'
\set usr_analyst_name    'SOC Analyst'
\set usr_analyst_role    'analyst'

\set usr_operator_sub    'usr-operator-01'
\set usr_operator_name   'Platform Operator'
\set usr_operator_role   'operator'

\set usr_admin_sub       'usr-admin-01'
\set usr_admin_name      'Security Admin'
\set usr_admin_role      'admin'

INSERT INTO kwall_agents (agent_id, host_id, version, healthy, last_seen_ns)
VALUES
    (:'agent_cp_id',   :'agent_cp_host',   :'agent_version', :agent_cp_healthy,   :agent_cp_ts),
    (:'agent_w1_id',   :'agent_w1_host',   :'agent_version', :agent_w1_healthy,   :agent_w1_ts),
    (:'agent_w2_id',   :'agent_w2_host',   :'agent_version', :agent_w2_healthy,   :agent_w2_ts),
    (:'agent_edge_id', :'agent_edge_host', :'agent_version', :agent_edge_healthy, :agent_edge_ts)
ON CONFLICT (agent_id) DO NOTHING;

INSERT INTO kwall_rbac_users (subject, display_name, role_name, enabled, updated_at_ns)
VALUES
    (:'usr_viewer_sub',   :'usr_viewer_name',   :'usr_viewer_role',   TRUE, :users_ts_ns),
    (:'usr_analyst_sub',  :'usr_analyst_name',  :'usr_analyst_role',  TRUE, :users_ts_ns),
    (:'usr_operator_sub', :'usr_operator_name', :'usr_operator_role', TRUE, :users_ts_ns),
    (:'usr_admin_sub',    :'usr_admin_name',    :'usr_admin_role',    TRUE, :users_ts_ns)
ON CONFLICT (subject) DO NOTHING;
