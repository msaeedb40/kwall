//! Declarative firewall policy compiler and fast-path rule evaluator.

use kwall_common::PolicyId;
use kwall_core::EnforcementAction;
use kwall_network::{Cidr, Direction, Protocol};
use serde::{Deserialize, Serialize};
use std::net::IpAddr;

/// Single L3/L4 firewall rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirewallRule {
    pub policy_id: PolicyId,
    /// Lower priority evaluates first.
    pub priority: u32,
    pub direction: Direction,
    pub protocol: Protocol,
    pub cidr: Cidr,
    pub port_start: u16,
    pub port_end: u16,
    pub action: EnforcementAction,
}

impl FirewallRule {
    pub fn matches(&self, direction: Direction, protocol: Protocol, ip: IpAddr, port: u16) -> bool {
        if self.direction != direction {
            return false;
        }
        if self.protocol != Protocol::Any && self.protocol != protocol {
            return false;
        }
        if !self.cidr.contains(ip) {
            return false;
        }
        port >= self.port_start && port <= self.port_end
    }
}

/// Priority-ordered firewall rule table (default-deny or default-allow configurable).
#[derive(Debug, Clone)]
pub struct FirewallEngine {
    rules: Vec<FirewallRule>,
    pub default_action: EnforcementAction,
}

impl FirewallEngine {
    pub fn new(mut rules: Vec<FirewallRule>, default_action: EnforcementAction) -> Self {
        rules.sort_by_key(|r| r.priority);
        Self {
            rules,
            default_action,
        }
    }

    pub fn evaluate(
        &self,
        direction: Direction,
        protocol: Protocol,
        ip: IpAddr,
        port: u16,
    ) -> EnforcementAction {
        for rule in &self.rules {
            if rule.matches(direction, protocol, ip, port) {
                return rule.action;
            }
        }
        self.default_action
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn evaluates_rules_in_priority_order() -> Result<(), kwall_common::CommonError> {
        let rules = vec![
            FirewallRule {
                policy_id: PolicyId::new("deny-all-tcp")?,
                priority: 100,
                direction: Direction::Ingress,
                protocol: Protocol::Tcp,
                cidr: Cidr {
                    network: IpAddr::V4(Ipv4Addr::new(0, 0, 0, 0)),
                    prefix_len: 0,
                },
                port_start: 1,
                port_end: 65_535,
                action: EnforcementAction::Drop,
            },
            FirewallRule {
                policy_id: PolicyId::new("allow-https")?,
                priority: 10,
                direction: Direction::Ingress,
                protocol: Protocol::Tcp,
                cidr: Cidr {
                    network: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 0)),
                    prefix_len: 8,
                },
                port_start: 443,
                port_end: 443,
                action: EnforcementAction::Allow,
            },
        ];
        let engine = FirewallEngine::new(rules, EnforcementAction::Allow);
        let src = IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3));
        assert_eq!(
            engine.evaluate(Direction::Ingress, Protocol::Tcp, src, 443),
            EnforcementAction::Allow
        );
        assert_eq!(
            engine.evaluate(Direction::Ingress, Protocol::Tcp, src, 22),
            EnforcementAction::Drop
        );
        Ok(())
    }
}
