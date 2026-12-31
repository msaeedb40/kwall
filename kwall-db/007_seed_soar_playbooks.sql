-- Seed baseline SOAR playbooks using psql variables (default: dry-run, automatic_blocking = FALSE).

\set seed_ts_ns           1735640000000000000
\set auto_block_default   FALSE

\set pb_block_ip_id       'pb-block-ip'
\set pb_block_ip_name     'Block Malicious Source IP'
\set pb_block_ip_actions  '["block_ip"]'

\set pb_deny_flow_id      'pb-deny-flow'
\set pb_deny_flow_name    'Deny Anomalous Network Flow'
\set pb_deny_flow_actions '["deny_flow"]'

\set pb_isolate_id        'pb-isolate-workload'
\set pb_isolate_name      'Isolate Compromised Kubernetes Workload'
\set pb_isolate_actions   '["isolate_workload", "apply_policy"]'

\set pb_revoke_id         'pb-revoke-access'
\set pb_revoke_name       'Revoke Privileged Session Access'
\set pb_revoke_actions    '["revoke_access"]'

INSERT INTO kwall_soar_playbooks (
    playbook_id, name, actions_json, automatic_blocking, enabled, updated_at_ns
)
VALUES
    (:'pb_block_ip_id',  :'pb_block_ip_name',  :'pb_block_ip_actions'::jsonb,  :auto_block_default, TRUE, :seed_ts_ns),
    (:'pb_deny_flow_id', :'pb_deny_flow_name', :'pb_deny_flow_actions'::jsonb, :auto_block_default, TRUE, :seed_ts_ns),
    (:'pb_isolate_id',   :'pb_isolate_name',   :'pb_isolate_actions'::jsonb,   :auto_block_default, TRUE, :seed_ts_ns),
    (:'pb_revoke_id',    :'pb_revoke_name',    :'pb_revoke_actions'::jsonb,    :auto_block_default, TRUE, :seed_ts_ns)
ON CONFLICT (playbook_id) DO NOTHING;
