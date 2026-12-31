-- Seed security alerts, correlated XDR incidents, and RBAC audit records using psql variables.

\set evt1_id         'evt-1001'
\set evt1_host       'k8s-worker-01'
\set evt1_cat        'network'
\set evt1_sev        'high'
\set evt1_summary    'SYN flood threshold exceeded from 203.0.113.9 on eth0'
\set evt1_ts         1735643400000000000
\set evt1_payload    '{"src_ip": "203.0.113.9", "dst_port": 443, "protocol": "tcp", "mitre": "T1498", "pps": 14200, "action": "drop"}'

\set evt2_id         'evt-1002'
\set evt2_host       'k8s-worker-01'
\set evt2_cat        'dns'
\set evt2_sev        'critical'
\set evt2_summary    'DNS query resolved to blocklisted C2 domain c2.malware.example'
\set evt2_ts         1735643460000000000
\set evt2_payload    '{"domain": "c2.malware.example", "qtype": "A", "pid": 4210, "comm": "curl", "mitre": "T1071", "action": "drop"}'

\set evt3_id         'evt-1003'
\set evt3_host       'k8s-worker-02'
\set evt3_cat        'process'
\set evt3_sev        'medium'
\set evt3_summary    'Root user spawned outbound download utility curl in container'
\set evt3_ts         1735643500000000000
\set evt3_payload    '{"pid": 5821, "ppid": 1, "uid": 0, "comm": "curl", "namespace": "prod", "pod": "api-7f9b", "mitre": "T1105"}'

\set evt4_id         'evt-1004'
\set evt4_host       'k8s-worker-02'
\set evt4_cat        'filesystem'
\set evt4_sev        'high'
\set evt4_summary    'Unauthorized write attempt to /etc/shadow blocked by runtime policy'
\set evt4_ts         1735643520000000000
\set evt4_payload    '{"path": "/etc/shadow", "op": "write", "pid": 6102, "uid": 1000, "action": "alert"}'

\set evt5_id         'evt-1005'
\set evt5_host       'linux-edge-01'
\set evt5_cat        'identity'
\set evt5_sev        'high'
\set evt5_summary    'Unexpected privilege escalation transition uid 1000 -> 0 detected'
\set evt5_ts         1735643540000000000
\set evt5_payload    '{"old_uid": 1000, "new_uid": 0, "pid": 7330, "comm": "sudo", "mitre": "T1548"}'

\set evt6_id         'evt-1006'
\set evt6_host       'k8s-cp-01'
\set evt6_cat        'kubernetes'
\set evt6_sev        'info'
\set evt6_summary    'KwallSecurityPolicy production-baseline-audit reconciled to Ready'
\set evt6_ts         1735643560000000000
\set evt6_payload    '{"namespace": "kwall-system", "policy": "production-baseline-audit", "phase": "Ready", "nodes_ready": 3}'

\set inc1_id         'inc-2001'
\set inc1_title      'Sustained SYN Flood from 203.0.113.9'
\set inc1_sev        'high'
\set inc1_status     'contained'
\set inc1_dedup      'syn-flood:203.0.113.9'
\set inc1_created    1735643400000000000
\set inc1_updated    1735643490000000000

\set inc2_id         'inc-2002'
\set inc2_title      'C2 Beacon Attempt to c2.malware.example'
\set inc2_sev        'critical'
\set inc2_status     'open'
\set inc2_dedup      'dns-c2:k8s-worker-01:c2.malware.example'
\set inc2_created    1735643460000000000
\set inc2_updated    1735643500000000000

\set inc3_id         'inc-2003'
\set inc3_title      'Privilege Escalation on linux-edge-01'
\set inc3_sev        'high'
\set inc3_status     'triaging'
\set inc3_dedup      'privesc:linux-edge-01:7330'
\set inc3_created    1735643540000000000
\set inc3_updated    1735643580000000000

\set inc4_id         'inc-2004'
\set inc4_title      'Sensitive File Write Alert (/etc/shadow)'
\set inc4_sev        'medium'
\set inc4_status     'resolved'
\set inc4_dedup      'fim:k8s-worker-02:/etc/shadow'
\set inc4_created    1735643520000000000
\set inc4_updated    1735643595000000000

\set aud1_id         'aud-3001'
\set aud1_role       'operator'
\set aud1_action     'policy.apply'
\set aud1_target     'pol-prod-default'
\set aud1_allowed    TRUE
\set aud1_ts         1735643300000000000

\set aud2_id         'aud-3002'
\set aud2_role       'analyst'
\set aud2_action     'incident.update'
\set aud2_target     'inc-2003'
\set aud2_allowed    TRUE
\set aud2_ts         1735643580000000000

\set aud3_id         'aud-3003'
\set aud3_role       'viewer'
\set aud3_action     'playbook.execute'
\set aud3_target     'pb-block-ip'
\set aud3_allowed    FALSE
\set aud3_ts         1735643585000000000

\set aud4_id         'aud-3004'
\set aud4_role       'admin'
\set aud4_action     'firewall.create'
\set aud4_target     'fw-allow-https-in'
\set aud4_allowed    TRUE
\set aud4_ts         1735643590000000000

INSERT INTO kwall_alerts (
    event_id, host_id, category, severity, summary, timestamp_ns, payload_json
)
VALUES
    (:'evt1_id', :'evt1_host', :'evt1_cat', :'evt1_sev', :'evt1_summary', :evt1_ts, :'evt1_payload'::jsonb),
    (:'evt2_id', :'evt2_host', :'evt2_cat', :'evt2_sev', :'evt2_summary', :evt2_ts, :'evt2_payload'::jsonb),
    (:'evt3_id', :'evt3_host', :'evt3_cat', :'evt3_sev', :'evt3_summary', :evt3_ts, :'evt3_payload'::jsonb),
    (:'evt4_id', :'evt4_host', :'evt4_cat', :'evt4_sev', :'evt4_summary', :evt4_ts, :'evt4_payload'::jsonb),
    (:'evt5_id', :'evt5_host', :'evt5_cat', :'evt5_sev', :'evt5_summary', :evt5_ts, :'evt5_payload'::jsonb),
    (:'evt6_id', :'evt6_host', :'evt6_cat', :'evt6_sev', :'evt6_summary', :evt6_ts, :'evt6_payload'::jsonb)
ON CONFLICT (event_id) DO NOTHING;

INSERT INTO kwall_incidents (
    incident_id, title, severity, status, dedup_key, created_at_ns, updated_at_ns
)
VALUES
    (:'inc1_id', :'inc1_title', :'inc1_sev', :'inc1_status', :'inc1_dedup', :inc1_created, :inc1_updated),
    (:'inc2_id', :'inc2_title', :'inc2_sev', :'inc2_status', :'inc2_dedup', :inc2_created, :inc2_updated),
    (:'inc3_id', :'inc3_title', :'inc3_sev', :'inc3_status', :'inc3_dedup', :inc3_created, :inc3_updated),
    (:'inc4_id', :'inc4_title', :'inc4_sev', :'inc4_status', :'inc4_dedup', :inc4_created, :inc4_updated)
ON CONFLICT (incident_id) DO NOTHING;

INSERT INTO kwall_audit_records (
    record_id, actor_role, action, target, allowed, timestamp_ns
)
VALUES
    (:'aud1_id', :'aud1_role', :'aud1_action', :'aud1_target', :aud1_allowed, :aud1_ts),
    (:'aud2_id', :'aud2_role', :'aud2_action', :'aud2_target', :aud2_allowed, :aud2_ts),
    (:'aud3_id', :'aud3_role', :'aud3_action', :'aud3_target', :aud3_allowed, :aud3_ts),
    (:'aud4_id', :'aud4_role', :'aud4_action', :'aud4_target', :aud4_allowed, :aud4_ts)
ON CONFLICT (record_id) DO NOTHING;
