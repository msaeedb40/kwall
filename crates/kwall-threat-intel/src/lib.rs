//! Threat intelligence IOC feed store, MITRE ATT&CK mapping, and risk scoring.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Kind of Indicator of Compromise (IOC).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IocKind {
    Ip,
    Domain,
    Sha256,
}

/// Stored threat intelligence entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IocEntry {
    pub kind: IocKind,
    pub value: String,
    pub confidence: u8,
    pub mitre_technique: Option<String>,
    pub source: String,
}

/// In-memory IOC reputation catalog.
#[derive(Debug, Default)]
pub struct ThreatIntelFeed {
    entries: BTreeMap<(IocKind, String), IocEntry>,
}

impl ThreatIntelFeed {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&mut self, entry: IocEntry) {
        let key = (entry.kind, entry.value.to_ascii_lowercase());
        self.entries.insert(key, entry);
    }

    pub fn lookup(&self, kind: IocKind, value: &str) -> Option<&IocEntry> {
        self.entries.get(&(kind, value.to_ascii_lowercase()))
    }
}

/// Combine base severity score and threat-intel confidence into a clamped `0..=100` risk score.
pub fn composite_risk_score(base_score: u8, intel_confidence: u8) -> u8 {
    let total = u16::from(base_score).saturating_add(u16::from(intel_confidence) / 2);
    u8::try_from(total.min(100)).unwrap_or(100)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn looks_up_ioc_and_clamps_risk_score() {
        let mut feed = ThreatIntelFeed::new();
        feed.insert(IocEntry {
            kind: IocKind::Domain,
            value: "C2.Evil.Example".to_owned(),
            confidence: 90,
            mitre_technique: Some("T1071".to_owned()),
            source: "internal-feed".to_owned(),
        });
        assert!(feed.lookup(IocKind::Domain, "c2.evil.example").is_some());
        assert_eq!(composite_risk_score(70, 90), 100);
        assert_eq!(composite_risk_score(40, 20), 50);
    }
}
