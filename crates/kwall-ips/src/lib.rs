//! Intrusion Prevention System (IPS) dynamic blocklist with TTLs, safe allowlists, and rollback.

use kwall_common::TimestampNs;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

/// Active IPS block entry synced to kernel `KWALL_IPV4_BLOCKLIST` / `KWALL_IPV6_BLOCKLIST` maps.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockEntry {
    pub ip: IpAddr,
    pub reason: String,
    pub created_at: TimestampNs,
    pub expires_at: TimestampNs,
}

/// Safe IPS blocklist manager protecting allowlisted infrastructure IPs.
#[derive(Debug, Default)]
pub struct IpsBlocklist {
    allowlist: BTreeSet<IpAddr>,
    blocked: BTreeMap<IpAddr, BlockEntry>,
}

impl IpsBlocklist {
    pub fn new(allowlist: impl IntoIterator<Item = IpAddr>) -> Self {
        Self {
            allowlist: allowlist.into_iter().collect(),
            blocked: BTreeMap::new(),
        }
    }

    /// Attempt to block `ip`. Returns `false` if the IP is safely allowlisted.
    pub fn block(
        &mut self,
        ip: IpAddr,
        reason: impl Into<String>,
        now: TimestampNs,
        ttl_secs: u64,
    ) -> bool {
        if self.allowlist.contains(&ip) {
            return false;
        }
        let expires_at = TimestampNs(
            now.as_nanos()
                .saturating_add(ttl_secs.saturating_mul(1_000_000_000)),
        );
        self.blocked.insert(
            ip,
            BlockEntry {
                ip,
                reason: reason.into(),
                created_at: now,
                expires_at,
            },
        );
        true
    }

    /// Remove an active block (rollback).
    pub fn unblock(&mut self, ip: IpAddr) -> Option<BlockEntry> {
        self.blocked.remove(&ip)
    }

    pub fn is_blocked(&self, ip: IpAddr, now: TimestampNs) -> bool {
        self.blocked
            .get(&ip)
            .is_some_and(|entry| entry.expires_at > now)
    }

    /// Evict expired blocks and return how many entries were purged.
    pub fn purge_expired(&mut self, now: TimestampNs) -> u64 {
        let before = self.blocked.len();
        self.blocked.retain(|_, entry| entry.expires_at > now);
        u64::try_from(before.saturating_sub(self.blocked.len())).unwrap_or(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn protects_allowlist_and_expires_blocks() {
        let safe = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1));
        let bad = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 9));
        let mut ips = IpsBlocklist::new([safe]);

        assert!(!ips.block(safe, "test", TimestampNs::from_secs(10), 60));
        assert!(ips.block(bad, "syn flood", TimestampNs::from_secs(10), 60));
        assert!(ips.is_blocked(bad, TimestampNs::from_secs(30)));
        assert!(!ips.is_blocked(bad, TimestampNs::from_secs(71)));
        assert_eq!(ips.purge_expired(TimestampNs::from_secs(71)), 1);
    }
}
