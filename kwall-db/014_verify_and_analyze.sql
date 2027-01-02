-- Final planner statistics refresh & post-initialization sanity checks (014).
-- Runs after all seed scripts (003-012) and hardening migration (013).

ANALYZE
    kwall_agents,
    kwall_policies,
    kwall_firewall_rules,
    kwall_alerts,
    kwall_incidents,
    kwall_soar_playbooks,
    kwall_threat_intel_iocs,
    kwall_rbac_roles,
    kwall_rbac_users,
    kwall_audit_records,
    kwall_module_items;

DO $$
DECLARE
    v_role_count    INTEGER;
    v_bad_ports     INTEGER;
BEGIN
    SELECT COUNT(*) INTO v_role_count FROM kwall_rbac_roles;
    IF v_role_count <> 4 THEN
        RAISE EXCEPTION 'Expected exactly 4 RBAC roles, found %', v_role_count;
    END IF;

    SELECT COUNT(*) INTO v_bad_ports
    FROM kwall_firewall_rules
    WHERE port_end < port_start;
    IF v_bad_ports > 0 THEN
        RAISE EXCEPTION 'Found % firewall rule(s) with port_end < port_start', v_bad_ports;
    END IF;
END;
$$;
