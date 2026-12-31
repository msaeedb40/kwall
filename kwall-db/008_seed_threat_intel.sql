-- Seed Threat Intelligence IOCs using psql variables (RFC 5737 / .example safe defaults).

\set seed_ts_ns          1735640000000000000
\set ioc_source          'kwall-seed'

\set ioc_syn_id          'ioc-ip-syn-flood'
\set ioc_syn_kind        'ip'
\set ioc_syn_val         '203.0.113.9'
\set ioc_syn_conf        90
\set ioc_syn_mitre       'T1498'

\set ioc_scan_id         'ioc-ip-scanner'
\set ioc_scan_kind       'ip'
\set ioc_scan_val        '198.51.100.42'
\set ioc_scan_conf       75
\set ioc_scan_mitre      'T1046'

\set ioc_c2_id           'ioc-dom-c2'
\set ioc_c2_kind         'domain'
\set ioc_c2_val          'c2.malware.example'
\set ioc_c2_conf         95
\set ioc_c2_mitre        'T1071'

\set ioc_hash_id         'ioc-hash-sample'
\set ioc_hash_kind       'sha256'
\set ioc_hash_val        'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'
\set ioc_hash_conf       60
\set ioc_hash_mitre      'T1204'

INSERT INTO kwall_threat_intel_iocs (
    ioc_id, kind, value, confidence, mitre_technique, source, updated_at_ns
)
VALUES
    (:'ioc_syn_id',  :'ioc_syn_kind',  :'ioc_syn_val',  :ioc_syn_conf,  :'ioc_syn_mitre',  :'ioc_source', :seed_ts_ns),
    (:'ioc_scan_id', :'ioc_scan_kind', :'ioc_scan_val', :ioc_scan_conf, :'ioc_scan_mitre', :'ioc_source', :seed_ts_ns),
    (:'ioc_c2_id',   :'ioc_c2_kind',   :'ioc_c2_val',   :ioc_c2_conf,   :'ioc_c2_mitre',   :'ioc_source', :seed_ts_ns),
    (:'ioc_hash_id', :'ioc_hash_kind', :'ioc_hash_val', :ioc_hash_conf, :'ioc_hash_mitre', :'ioc_source', :seed_ts_ns)
ON CONFLICT (kind, value) DO NOTHING;
