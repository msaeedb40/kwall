//! Signature-based Intrusion Detection System (IDS) emitting alerts on unified events.

use kwall_core::{EventCategory, EventSeverity, UnifiedEvent};
use serde::{Deserialize, Serialize};

/// Lightweight IDS detection rule matched against event summaries/categories.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdsRule {
    pub id: String,
    pub category: EventCategory,
    pub needle: String,
    pub severity: EventSeverity,
    pub mitre_technique: Option<String>,
}

/// Generated IDS security alert.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdsAlert {
    pub rule_id: String,
    pub severity: EventSeverity,
    pub message: String,
    pub mitre_technique: Option<String>,
}

/// Stateless IDS evaluator over incoming unified events.
#[derive(Debug, Default)]
pub struct IdsEngine {
    rules: Vec<IdsRule>,
}

impl IdsEngine {
    pub fn new(rules: Vec<IdsRule>) -> Self {
        Self { rules }
    }

    pub fn inspect(&self, event: &UnifiedEvent) -> Vec<IdsAlert> {
        let haystack = event.summary.to_ascii_lowercase();
        let mut alerts = Vec::new();
        for rule in &self.rules {
            if rule.category == event.category
                && haystack.contains(&rule.needle.to_ascii_lowercase())
            {
                alerts.push(IdsAlert {
                    rule_id: rule.id.clone(),
                    severity: rule.severity,
                    message: format!("IDS rule {} matched: {}", rule.id, event.summary),
                    mitre_technique: rule.mitre_technique.clone(),
                });
            }
        }
        alerts
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kwall_common::{EventId, HostId, TimestampNs};

    #[test]
    fn emits_alert_for_matching_rule() -> Result<(), kwall_common::CommonError> {
        let engine = IdsEngine::new(vec![IdsRule {
            id: "IDS-001".to_owned(),
            category: EventCategory::Network,
            needle: "port scan".to_owned(),
            severity: EventSeverity::High,
            mitre_technique: Some("T1046".to_owned()),
        }]);
        let ev = UnifiedEvent {
            schema_version: UnifiedEvent::CURRENT_SCHEMA_VERSION,
            event_id: EventId::new("e1")?,
            timestamp: TimestampNs::from_secs(1),
            host_id: HostId::new("n1")?,
            category: EventCategory::Network,
            severity: EventSeverity::Medium,
            summary: "Potential TCP port scan detected".to_owned(),
            process: None,
            container_id: None,
            kubernetes: None,
            flow_id: None,
            security_context: None,
            trace_context: None,
        };
        let alerts = engine.inspect(&ev);
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].rule_id, "IDS-001");
        Ok(())
    }
}
