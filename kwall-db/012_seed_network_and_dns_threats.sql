-- Seed IPv6/egress firewall rules, DNS & lateral-movement alerts, extra IOCs, and audit entries using psql variables.

\set seed_ts_ns           1735644200000000000
\set ioc_source           'kwall-seed-net'

\set fw_grpc_id           'fw-allow-grpc-internal'
\set fw_grpc_pol          'pol-k8s-egress'
\set fw_grpc_name         'allow-internal-grpc-9091'
\set fw_grpc_prio         25
\set fw_grpc_dir          'ingress'
\set fw_grpc_proto        'tcp'
\set fw_grpc_cidr         '10.0.0.0/8'
\set fw_grpc_port         9091
\set fw_grpc_action       'allow'

\set fw_v6_id             'fw-drop-ipv6-doc'
\set fw_v6_pol            'pol-prod-default'
\set fw_v6_name           'drop-ipv6-test-prefix'
\set fw_v6_prio           50
\set fw_v6_dir            'ingress'
\set fw_v6_proto          'any'
\set fw_v6_cidr           '2001:db8::/32'
\set fw_v6_port_start     0
\set fw_v6_port_end       65535
\set fw_v6_action         'drop'

\set ioc_exfil_id         'ioc-dom-exfil'
\set ioc_exfil_kind       'domain'
\set ioc_exfil_val        'exfil.dns-tunnel.example'
\set ioc_exfil_conf       88
\set ioc_exfil_mitre      'T1048.003'

\set ioc_v6_id            'ioc-ip-v6-scan'
\set ioc_v6_kind          'ip'
\set ioc_v6_val           '2001:db8::42'
\set ioc_v6_conf          70
\set ioc_v6_mitre         'T1046'

\set evt11_id             'evt-1011'
\set evt11_host           'k8s-worker-01'
\set evt11_cat            'dns'
\set evt11_sev            'high'
\set evt11_summary        'High-entropy DNS TXT query indicates potential tunneling'
\set evt11_ts             1735644210000000000
\set evt11_payload        '{"domain": "exfil.dns-tunnel.example", "qtype": "TXT", "latency_us": 4200, "mitre": "T1048.003", "action": "alert"}'

\set evt12_id             'evt-1012'
\set evt12_host           'k8s-worker-02'
\set evt12_cat            'network'
\set evt12_sev            'critical'
\set evt12_summary        'Unusual east-west lateral movement scan across pod subnet'
\set evt12_ts             1735644240000000000
\set evt12_payload        '{"src_pod": "worker-debug", "dst_cidr": "10.244.0.0/16", "dst_ports": [22, 5432, 6443], "mitre": "T1021", "action": "alert"}'

\set aud5_id              'aud-3005'
\set aud5_role            'operator'
\set aud5_action          'playbook.dry_run'
\set aud5_target          'pb-isolate-workload'
\set aud5_allowed         TRUE
\set aud5_ts              1735644250000000000

\set aud6_id              'aud-3006'
\set aud6_role            'analyst'
\set aud6_action          'firewall.delete'
\set aud6_target          'fw-allow-https-in'
\set aud6_allowed         FALSE
\set aud6_ts              1735644260000000000

INSERT INTO kwall_firewall_rules (
    rule_id, policy_id, name, priority, direction, protocol, cidr,
    port_start, port_end, action, enabled, version, updated_at_ns
)
VALUES
    (:'fw_grpc_id', :'fw_grpc_pol', :'fw_grpc_name', :fw_grpc_prio, :'fw_grpc_dir', :'fw_grpc_proto', :'fw_grpc_cidr', :fw_grpc_port, :fw_grpc_port, :'fw_grpc_action', TRUE, 1, :seed_ts_ns),
    (:'fw_v6_id',   :'fw_v6_pol',   :'fw_v6_name',   :fw_v6_prio,   :'fw_v6_dir',   :'fw_v6_proto',   :'fw_v6_cidr',   :fw_v6_port_start, :fw_v6_port_end, :'fw_v6_action', TRUE, 1, :seed_ts_ns)
ON CONFLICT (rule_id) DO NOTHING;

INSERT INTO kwall_threat_intel_iocs (
    ioc_id, kind, value, confidence, mitre_technique, source, updated_at_ns
)
VALUES
    (:'ioc_exfil_id', :'ioc_exfil_kind', :'ioc_exfil_val', :ioc_exfil_conf, :'ioc_exfil_mitre', :'ioc_source', :seed_ts_ns),
    (:'ioc_v6_id',    :'ioc_v6_kind',    :'ioc_v6_val',    :ioc_v6_conf,    :'ioc_v6_mitre',    :'ioc_source', :seed_ts_ns)
ON CONFLICT (kind, value) DO NOTHING;

INSERT INTO kwall_alerts (
    event_id, host_id, category, severity, summary, timestamp_ns, payload_json
)
VALUES
    (:'evt11_id', :'evt11_host', :'evt11_cat', :'evt11_sev', :'evt11_summary', :evt11_ts, :'evt11_payload'::jsonb),
    (:'evt12_id', :'evt12_host', :'evt12_cat', :'evt12_sev', :'evt12_summary', :evt12_ts, :'evt12_payload'::jsonb)
ON CONFLICT (event_id) DO NOTHING;

INSERT INTO kwall_audit_records (
    record_id, actor_role, action, target, allowed, timestamp_ns
)
VALUES
    (:'aud5_id', :'aud5_role', :'aud5_action', :'aud5_target', :aud5_allowed, :aud5_ts),
    (:'aud6_id', :'aud6_role', :'aud6_action', :'aud6_target', :aud6_allowed, :aud6_ts)
ON CONFLICT (record_id) DO NOTHING;
