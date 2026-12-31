//! DNS query observability and malicious domain enforcement.

use kwall_core::EnforcementAction;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// Structured DNS telemetry sample extracted from network/eBPF hooks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsQueryEvent {
    pub domain: String,
    pub qtype: u16,
    pub rcode: u16,
    pub latency_us: u64,
}

/// Malicious domain matcher for DNS security policies.
#[derive(Debug, Default)]
pub struct DnsGuard {
    blocked_domains: BTreeSet<String>,
}

impl DnsGuard {
    pub fn new(domains: impl IntoIterator<Item = String>) -> Self {
        let blocked_domains = domains
            .into_iter()
            .map(|d| d.trim().trim_end_matches('.').to_ascii_lowercase())
            .collect();
        Self { blocked_domains }
    }

    /// Returns `Drop` if the domain (or any parent suffix) is blocklisted, otherwise `Allow`.
    pub fn inspect(&self, domain: &str) -> EnforcementAction {
        let normalized = domain.trim().trim_end_matches('.').to_ascii_lowercase();
        let mut candidate = normalized.as_str();
        loop {
            if self.blocked_domains.contains(candidate) {
                return EnforcementAction::Drop;
            }
            match candidate.split_once('.') {
                Some((_, rest)) => candidate = rest,
                None => return EnforcementAction::Allow,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_exact_and_subdomain_matches() {
        let guard = DnsGuard::new(["malware.example".to_owned()]);
        assert_eq!(guard.inspect("malware.example."), EnforcementAction::Drop);
        assert_eq!(
            guard.inspect("c2.sub.malware.example"),
            EnforcementAction::Drop
        );
        assert_eq!(guard.inspect("kwall.io"), EnforcementAction::Allow);
    }
}
