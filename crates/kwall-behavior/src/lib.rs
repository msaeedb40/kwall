//! Behavioral anomaly detection for processes, outbound traffic, and lateral movement.

use kwall_core::{EventCategory, UnifiedEvent};
use serde::{Deserialize, Serialize};

/// Behavioral anomaly signal emitted before cross-domain correlation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BehaviorSignal {
    pub event_summary: String,
    pub anomaly_score: u8,
    pub reason: String,
}

/// Evaluates an event for common suspicious behavioral heuristics.
pub fn analyze_behavior(event: &UnifiedEvent) -> Option<BehaviorSignal> {
    let summary_lc = event.summary.to_ascii_lowercase();
    if event.category == EventCategory::Process
        && (summary_lc.contains("curl") || summary_lc.contains("wget"))
        && event.process.as_ref().is_some_and(|p| p.uid == 0)
    {
        return Some(BehaviorSignal {
            event_summary: event.summary.clone(),
            anomaly_score: 70,
            reason: "root user spawned outbound download utility".to_owned(),
        });
    }
    if event.category == EventCategory::Network && summary_lc.contains("lateral") {
        return Some(BehaviorSignal {
            event_summary: event.summary.clone(),
            anomaly_score: 80,
            reason: "potential lateral movement communication pattern".to_owned(),
        });
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use kwall_common::{EventId, HostId, TimestampNs};
    use kwall_core::{EventSeverity, ProcessContext};

    #[test]
    fn flags_root_curl_execution() -> Result<(), kwall_common::CommonError> {
        let ev = UnifiedEvent {
            schema_version: UnifiedEvent::CURRENT_SCHEMA_VERSION,
            event_id: EventId::new("e1")?,
            timestamp: TimestampNs::from_secs(1),
            host_id: HostId::new("h1")?,
            category: EventCategory::Process,
            severity: EventSeverity::Medium,
            summary: "exec curl https://evil.example".to_owned(),
            process: Some(ProcessContext {
                pid: 20,
                ppid: 1,
                uid: 0,
                gid: 0,
                comm: "curl".to_owned(),
                executable: None,
            }),
            container_id: None,
            kubernetes: None,
            flow_id: None,
            security_context: None,
            trace_context: None,
        };
        let sig = analyze_behavior(&ev);
        assert_eq!(sig.map(|s| s.anomaly_score), Some(70));
        Ok(())
    }
}
