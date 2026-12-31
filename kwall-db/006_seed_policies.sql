-- Seed baseline kWALL security policies and L3/L4 firewall rules using psql variables.
-- Safe defaults: audit enforcement mode and explicit allow rules before default-deny.

\set seed_ts_ns           1735640000000000000
\set enforcement_default  'audit'
\set policy_version       1

\set pol_prod_id          'pol-prod-default'
\set pol_prod_name        'production-baseline-audit'
\set pol_prod_body        '{"network": true, "runtime": true, "ebpf": {"xdp": true, "tc": true, "tracepoints": true}, "automaticBlocking": false}'

\set pol_k8s_id           'pol-k8s-egress'
\set pol_k8s_name         'kubernetes-egress-guard'
\set pol_k8s_body         '{"ingress": true, "egress": true, "ipv4": true, "ipv6": true, "protocols": ["TCP", "UDP", "ICMP"]}'

\set fw_https_id          'fw-allow-https-in'
\set fw_https_name        'allow-https-ingress'
\set fw_https_priority    10
\set fw_https_dir         'ingress'
\set fw_https_proto       'tcp'
\set fw_https_cidr        '0.0.0.0/0'
\set fw_https_port        443
\set fw_https_action      'allow'

\set fw_dns_id            'fw-allow-dns-out'
\set fw_dns_name          'allow-dns-egress'
\set fw_dns_priority      20
\set fw_dns_dir           'egress'
\set fw_dns_proto         'udp'
\set fw_dns_cidr          '0.0.0.0/0'
\set fw_dns_port          53
\set fw_dns_action        'allow'

\set fw_metrics_id        'fw-allow-metrics-in'
\set fw_metrics_name      'allow-prometheus-scrape'
\set fw_metrics_priority  30
\set fw_metrics_dir       'ingress'
\set fw_metrics_proto     'tcp'
\set fw_metrics_cidr      '10.0.0.0/8'
\set fw_metrics_port      9090
\set fw_metrics_action    'allow'

\set fw_ssh_id            'fw-alert-ssh-in'
\set fw_ssh_name          'alert-external-ssh-ingress'
\set fw_ssh_priority      100
\set fw_ssh_dir           'ingress'
\set fw_ssh_proto         'tcp'
\set fw_ssh_cidr          '0.0.0.0/0'
\set fw_ssh_port          22
\set fw_ssh_action        'alert'

INSERT INTO kwall_policies (policy_id, name, enforcement, enabled, version, body_json, updated_at_ns)
VALUES
    (:'pol_prod_id', :'pol_prod_name', :'enforcement_default', TRUE, :policy_version, :'pol_prod_body'::jsonb, :seed_ts_ns),
    (:'pol_k8s_id',  :'pol_k8s_name',  :'enforcement_default', TRUE, :policy_version, :'pol_k8s_body'::jsonb,  :seed_ts_ns)
ON CONFLICT (policy_id) DO NOTHING;

INSERT INTO kwall_firewall_rules (
    rule_id, policy_id, name, priority, direction, protocol, cidr,
    port_start, port_end, action, enabled, version, updated_at_ns
)
VALUES
    (:'fw_https_id',   :'pol_prod_id', :'fw_https_name',   :fw_https_priority,   :'fw_https_dir',   :'fw_https_proto',   :'fw_https_cidr',   :fw_https_port,   :fw_https_port,   :'fw_https_action',   TRUE, :policy_version, :seed_ts_ns),
    (:'fw_dns_id',     :'pol_k8s_id',  :'fw_dns_name',     :fw_dns_priority,     :'fw_dns_dir',     :'fw_dns_proto',     :'fw_dns_cidr',     :fw_dns_port,     :fw_dns_port,     :'fw_dns_action',     TRUE, :policy_version, :seed_ts_ns),
    (:'fw_metrics_id', :'pol_prod_id', :'fw_metrics_name', :fw_metrics_priority, :'fw_metrics_dir', :'fw_metrics_proto', :'fw_metrics_cidr', :fw_metrics_port, :fw_metrics_port, :'fw_metrics_action', TRUE, :policy_version, :seed_ts_ns),
    (:'fw_ssh_id',     :'pol_prod_id', :'fw_ssh_name',     :fw_ssh_priority,     :'fw_ssh_dir',     :'fw_ssh_proto',     :'fw_ssh_cidr',     :fw_ssh_port,     :fw_ssh_port,     :'fw_ssh_action',     TRUE, :policy_version, :seed_ts_ns)
ON CONFLICT (rule_id) DO NOTHING;
