//! Network flow lifecycle tracking and aggregation.

use kwall_common::TimestampNs;
use kwall_network::FlowKey;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Observed TCP/UDP connection lifecycle state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FlowState {
    New,
    Established,
    Closing,
    Closed,
    Dropped,
}

/// Aggregated counters for a single 5-tuple flow.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlowRecord {
    pub key: FlowKey,
    pub state: FlowState,
    pub packets: u64,
    pub bytes: u64,
    pub retransmissions: u64,
    pub drops: u64,
    pub first_seen: TimestampNs,
    pub last_seen: TimestampNs,
}

/// In-memory flow aggregator mirroring the kernel `KWALL_FLOWS` LRU map.
#[derive(Debug, Default)]
pub struct FlowAggregator {
    flows: BTreeMap<FlowKey, FlowRecord>,
}

impl FlowAggregator {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn observe(
        &mut self,
        key: FlowKey,
        bytes: u64,
        dropped: bool,
        retransmit: bool,
        now: TimestampNs,
    ) {
        let rec = self.flows.entry(key.clone()).or_insert(FlowRecord {
            key,
            state: FlowState::New,
            packets: 0,
            bytes: 0,
            retransmissions: 0,
            drops: 0,
            first_seen: now,
            last_seen: now,
        });
        rec.packets = rec.packets.saturating_add(1);
        rec.bytes = rec.bytes.saturating_add(bytes);
        rec.last_seen = now;
        if dropped {
            rec.drops = rec.drops.saturating_add(1);
            rec.state = FlowState::Dropped;
        } else if rec.state == FlowState::New && rec.packets > 1 {
            rec.state = FlowState::Established;
        }
        if retransmit {
            rec.retransmissions = rec.retransmissions.saturating_add(1);
        }
    }

    pub fn len(&self) -> u64 {
        u64::try_from(self.flows.len()).unwrap_or(u64::MAX)
    }

    pub fn is_empty(&self) -> bool {
        self.flows.is_empty()
    }

    pub fn get(&self, key: &FlowKey) -> Option<&FlowRecord> {
        self.flows.get(key)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kwall_network::Protocol;
    use std::net::{IpAddr, Ipv4Addr};

    #[test]
    fn aggregates_flow_lifecycle_and_counters() {
        let mut agg = FlowAggregator::new();
        let key = FlowKey {
            src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            dst_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 3)),
            src_port: 50_000,
            dst_port: 443,
            protocol: Protocol::Tcp,
        };
        agg.observe(key.clone(), 64, false, false, TimestampNs::from_secs(1));
        agg.observe(key.clone(), 1200, false, true, TimestampNs::from_secs(2));
        let rec = agg.get(&key);
        assert!(rec.is_some());
        if let Some(r) = rec {
            assert_eq!(r.state, FlowState::Established);
            assert_eq!(r.packets, 2);
            assert_eq!(r.bytes, 1264);
            assert_eq!(r.retransmissions, 1);
        }
    }
}
