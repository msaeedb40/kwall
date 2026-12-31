//! Shared network primitives, CIDR matching, and DDoS rate-tracking helpers.
//!
//! Uses explicit fixed-width integers (`u8`, `u16`, `u32`, `u64`).

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::net::IpAddr;

/// Supported L4 protocols.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Protocol {
    Tcp,
    Udp,
    Icmp,
    Any,
}

/// Traffic direction relative to the protected host or workload.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Direction {
    Ingress,
    Egress,
}

/// 5-tuple identifying a network flow (IPv4 or IPv6).
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct FlowKey {
    pub src_ip: IpAddr,
    pub dst_ip: IpAddr,
    pub src_port: u16,
    pub dst_port: u16,
    pub protocol: Protocol,
}

/// Simple CIDR prefix matcher for IPv4 and IPv6 addresses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Cidr {
    pub network: IpAddr,
    pub prefix_len: u8,
}

impl Cidr {
    pub fn contains(self, addr: IpAddr) -> bool {
        match (self.network, addr) {
            (IpAddr::V4(net), IpAddr::V4(ip)) => {
                if self.prefix_len == 0 {
                    return true;
                }
                if self.prefix_len >= 32 {
                    return net == ip;
                }
                let mask = u32::MAX << (32 - u32::from(self.prefix_len));
                (u32::from(net) & mask) == (u32::from(ip) & mask)
            }
            (IpAddr::V6(net), IpAddr::V6(ip)) => {
                if self.prefix_len == 0 {
                    return true;
                }
                if self.prefix_len >= 128 {
                    return net == ip;
                }
                let mask = u128::MAX << (128 - u32::from(self.prefix_len));
                (u128::from(net) & mask) == (u128::from(ip) & mask)
            }
            _ => false,
        }
    }
}

/// Per-source packet/SYN rate detector for DDoS mitigation.
#[derive(Debug, Clone)]
pub struct DdosTracker {
    pub pps_threshold: u64,
    pub syn_threshold: u64,
    counters: BTreeMap<IpAddr, (u64, u64)>,
}

impl DdosTracker {
    pub fn new(pps_threshold: u64, syn_threshold: u64) -> Self {
        Self {
            pps_threshold,
            syn_threshold,
            counters: BTreeMap::new(),
        }
    }

    /// Record a packet from `src_ip`. Returns `true` if the source exceeded DDoS thresholds.
    pub fn record_packet(&mut self, src_ip: IpAddr, is_syn: bool) -> bool {
        let entry = self.counters.entry(src_ip).or_insert((0, 0));
        entry.0 = entry.0.saturating_add(1);
        if is_syn {
            entry.1 = entry.1.saturating_add(1);
        }
        entry.0 >= self.pps_threshold || entry.1 >= self.syn_threshold
    }

    /// Reset per-window counters (called on each sampling tick).
    pub fn reset_window(&mut self) {
        self.counters.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn cidr_matches_ipv4_subnet() {
        let cidr = Cidr {
            network: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 0)),
            prefix_len: 8,
        };
        assert!(cidr.contains(IpAddr::V4(Ipv4Addr::new(10, 42, 1, 9))));
        assert!(!cidr.contains(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1))));
    }

    #[test]
    fn ddos_tracker_flags_syn_flood() {
        let mut tracker = DdosTracker::new(100, 3);
        let src = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5));
        assert!(!tracker.record_packet(src, true));
        assert!(!tracker.record_packet(src, true));
        assert!(tracker.record_packet(src, true));
        tracker.reset_window();
        assert!(!tracker.record_packet(src, true));
    }
}
