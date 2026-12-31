//! Threat detection synthesis combining event severity, behavior, and threat intelligence.

use kwall_core::EventSeverity;
use kwall_threat_intel::composite_risk_score;
use serde::{Deserialize, Serialize};

/// Risk-scored threat detection ready for XDR ingestion.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ThreatDetection {
    pub id: String,
    pub title: String,
    pub severity: EventSeverity,
    pub risk_score: u8,
    pub mitre_technique: Option<String>,
}

/// Build a risk-scored threat detection from base severity and optional IOC confidence.
pub fn score_detection(
    id: impl Into<String>,
    title: impl Into<String>,
    severity: EventSeverity,
    intel_confidence: u8,
    mitre_technique: Option<String>,
) -> ThreatDetection {
    let base = match severity {
        EventSeverity::Trace => 5,
        EventSeverity::Info => 15,
        EventSeverity::Low => 30,
        EventSeverity::Medium => 55,
        EventSeverity::High => 75,
        EventSeverity::Critical => 95,
    };
    ThreatDetection {
        id: id.into(),
        title: title.into(),
        severity,
        risk_score: composite_risk_score(base, intel_confidence),
        mitre_technique,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scores_high_severity_with_ioc_boost() {
        let det = score_detection(
            "det-1",
            "Suspicious egress",
            EventSeverity::High,
            30,
            Some("T1071".to_owned()),
        );
        assert_eq!(det.risk_score, 90);
    }
}
