//! Shared BPF map specifications, naming conventions, and utilization telemetry.
//!
//! Uses explicit fixed-width integers only (`u32`, `u64`).

use serde::{Deserialize, Serialize};

/// Canonical BPF map names shared between `kwall-ebpf` and `kwall-ebpf-loader`.
pub mod names {
    pub const EVENTS_RINGBUF: &str = "KWALL_EVENTS";
    pub const POLICY_MAP: &str = "KWALL_POLICIES";
    pub const IPV4_BLOCKLIST: &str = "KWALL_IPV4_BLOCKLIST";
    pub const IPV6_BLOCKLIST: &str = "KWALL_IPV6_BLOCKLIST";
    pub const FLOW_TABLE: &str = "KWALL_FLOWS";
    pub const PACKET_STATS: &str = "KWALL_PACKET_STATS";
    pub const PROGRAM_METRICS: &str = "KWALL_PROGRAM_METRICS";
}

/// Supported BPF map categories.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MapKind {
    RingBuf,
    Hash,
    LruHash,
    LpmTrie,
    PerCpuArray,
    Array,
}

/// Declarative descriptor for a kWALL eBPF map.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MapSpec {
    pub name: String,
    pub kind: MapKind,
    pub key_size_bytes: u32,
    pub value_size_bytes: u32,
    pub max_entries: u32,
    pub pinned: bool,
}

impl MapSpec {
    /// Returns the baseline map registry required by the shared eBPF foundation.
    pub fn baseline_specs() -> Vec<Self> {
        vec![
            Self {
                name: names::EVENTS_RINGBUF.to_owned(),
                kind: MapKind::RingBuf,
                key_size_bytes: 0,
                value_size_bytes: 0,
                max_entries: 16 * 1024 * 1024, // 16 MiB ring buffer
                pinned: false,
            },
            Self {
                name: names::POLICY_MAP.to_owned(),
                kind: MapKind::Hash,
                key_size_bytes: 16,
                value_size_bytes: 16,
                max_entries: 65_536,
                pinned: true,
            },
            Self {
                name: names::IPV4_BLOCKLIST.to_owned(),
                kind: MapKind::LpmTrie,
                key_size_bytes: 8,
                value_size_bytes: 8,
                max_entries: 131_072,
                pinned: true,
            },
            Self {
                name: names::IPV6_BLOCKLIST.to_owned(),
                kind: MapKind::LpmTrie,
                key_size_bytes: 20,
                value_size_bytes: 8,
                max_entries: 65_536,
                pinned: true,
            },
            Self {
                name: names::FLOW_TABLE.to_owned(),
                kind: MapKind::LruHash,
                key_size_bytes: 40,
                value_size_bytes: 64,
                max_entries: 262_144,
                pinned: false,
            },
            Self {
                name: names::PACKET_STATS.to_owned(),
                kind: MapKind::PerCpuArray,
                key_size_bytes: 4,
                value_size_bytes: 16,
                max_entries: 16,
                pinned: false,
            },
            Self {
                name: names::PROGRAM_METRICS.to_owned(),
                kind: MapKind::PerCpuArray,
                key_size_bytes: 4,
                value_size_bytes: 32,
                max_entries: 64,
                pinned: false,
            },
        ]
    }
}

/// Utilization snapshot reported to `kwall-observability`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MapUtilization {
    pub map_name: String,
    pub used_entries: u64,
    pub max_entries: u64,
    pub dropped_events: u64,
}

impl MapUtilization {
    /// Returns integer utilization percentage in `0..=100`.
    pub fn percent_full(&self) -> u8 {
        if self.max_entries == 0 {
            return 0;
        }
        let pct = self.used_entries.saturating_mul(100) / self.max_entries;
        u8::try_from(pct.min(100)).unwrap_or(100)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn baseline_specs_include_ringbuf_and_blocklists() {
        let specs = MapSpec::baseline_specs();
        assert!(specs.iter().any(|s| s.name == names::EVENTS_RINGBUF));
        assert!(specs.iter().any(|s| s.name == names::IPV4_BLOCKLIST));
        assert!(specs.iter().any(|s| s.name == names::FLOW_TABLE));
    }

    #[test]
    fn utilization_percentage_clamps_correctly() {
        let util = MapUtilization {
            map_name: names::FLOW_TABLE.to_owned(),
            used_entries: 120,
            max_entries: 100,
            dropped_events: 5,
        };
        assert_eq!(util.percent_full(), 100);
    }
}
