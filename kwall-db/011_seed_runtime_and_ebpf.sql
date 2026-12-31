-- Seed runtime, kernel, container, and eBPF observability records using psql variables.

\set pol_rt_id           'pol-runtime-fim'
\set pol_rt_name         'runtime-process-and-fim-guard'
\set pol_rt_enforce      'audit'
\set pol_rt_ver          1
\set pol_rt_body         '{"processMonitoring": true, "syscallMonitoring": true, "fileIntegrity": true, "hooks": ["tracepoints", "kprobes", "fentry"]}'
\set pol_rt_ts           1735644000000000000

\set evt7_id             'evt-1007'
\set evt7_host           'k8s-worker-01'
\set evt7_cat            'kernel'
\set evt7_sev            'high'
\set evt7_summary        'Kernel module load attempt detected via fentry hook'
\set evt7_ts             1735644010000000000
\set evt7_payload        '{"hook": "sys_module_load", "pid": 8821, "latency_ns": 18400, "return_code": 0, "mitre": "T1547.006"}'

\set evt8_id             'evt-1008'
\set evt8_host           'k8s-worker-02'
\set evt8_cat            'syscall'
\set evt8_sev            'medium'
\set evt8_summary        'Repeated ptrace syscall targeting container runtime process'
\set evt8_ts             1735644040000000000
\set evt8_payload        '{"syscall": "ptrace", "pid": 9104, "target_pid": 1420, "container_id": "ctr-api-02", "mitre": "T1055"}'

\set evt9_id             'evt-1009'
\set evt9_host           'k8s-cp-01'
\set evt9_cat            'container'
\set evt9_sev            'info'
\set evt9_summary        'Container cgroup registered with eBPF observability collector'
\set evt9_ts             1735644060000000000
\set evt9_payload        '{"cgroup_id": 40961, "container_id": "ctr-gateway-01", "image": "envoyproxy/envoy:v1.32", "runtime": "containerd"}'

\set evt10_id            'evt-1010'
\set evt10_host          'linux-edge-01'
\set evt10_cat           'observability'
\set evt10_sev           'low'
\set evt10_summary       'BPF Ring Buffer utilization reached 68% during traffic burst'
\set evt10_ts            1735644090000000000
\set evt10_payload       '{"map": "KWALL_EVENTS", "utilization_pct": 68, "dropped_events": 0, "fallback_hook": "kprobe"}'

\set inc5_id             'inc-2005'
\set inc5_title          'Suspicious Kernel Module Load on k8s-worker-01'
\set inc5_sev            'high'
\set inc5_status         'open'
\set inc5_dedup          'kernel-mod:k8s-worker-01:8821'
\set inc5_created        1735644010000000000
\set inc5_updated        1735644050000000000

\set inc6_id             'inc-2006'
\set inc6_title          'Container Process Injection Attempt (ptrace)'
\set inc6_sev            'medium'
\set inc6_status         'triaging'
\set inc6_dedup          'syscall-ptrace:k8s-worker-02:9104'
\set inc6_created        1735644040000000000
\set inc6_updated        1735644100000000000

INSERT INTO kwall_policies (policy_id, name, enforcement, enabled, version, body_json, updated_at_ns)
VALUES
    (:'pol_rt_id', :'pol_rt_name', :'pol_rt_enforce', TRUE, :pol_rt_ver, :'pol_rt_body'::jsonb, :pol_rt_ts)
ON CONFLICT (policy_id) DO NOTHING;

INSERT INTO kwall_alerts (
    event_id, host_id, category, severity, summary, timestamp_ns, payload_json
)
VALUES
    (:'evt7_id',  :'evt7_host',  :'evt7_cat',  :'evt7_sev',  :'evt7_summary',  :evt7_ts,  :'evt7_payload'::jsonb),
    (:'evt8_id',  :'evt8_host',  :'evt8_cat',  :'evt8_sev',  :'evt8_summary',  :evt8_ts,  :'evt8_payload'::jsonb),
    (:'evt9_id',  :'evt9_host',  :'evt9_cat',  :'evt9_sev',  :'evt9_summary',  :evt9_ts,  :'evt9_payload'::jsonb),
    (:'evt10_id', :'evt10_host', :'evt10_cat', :'evt10_sev', :'evt10_summary', :evt10_ts, :'evt10_payload'::jsonb)
ON CONFLICT (event_id) DO NOTHING;

INSERT INTO kwall_incidents (
    incident_id, title, severity, status, dedup_key, created_at_ns, updated_at_ns
)
VALUES
    (:'inc5_id', :'inc5_title', :'inc5_sev', :'inc5_status', :'inc5_dedup', :inc5_created, :inc5_updated),
    (:'inc6_id', :'inc6_title', :'inc6_sev', :'inc6_status', :'inc6_dedup', :inc6_created, :inc6_updated)
ON CONFLICT (incident_id) DO NOTHING;
