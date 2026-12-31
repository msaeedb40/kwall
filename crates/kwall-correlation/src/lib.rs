//! Cross-domain event correlation joining network, process, container, and trace signals.

use kwall_core::UnifiedEvent;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Correlated event cluster linked by a shared identifier (`flow_id`, `container_id`, or `pid`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CorrelatedGroup {
    pub correlation_key: String,
    pub events: Vec<UnifiedEvent>,
}

/// Groups unified events across security and observability domains by correlation key.
pub fn correlate_events(events: &[UnifiedEvent]) -> Vec<CorrelatedGroup> {
    let mut buckets: BTreeMap<String, Vec<UnifiedEvent>> = BTreeMap::new();
    for event in events {
        let key = if let Some(flow) = &event.flow_id {
            format!("flow:{flow}")
        } else if let Some(ctr) = &event.container_id {
            format!("container:{ctr}")
        } else if let Some(proc_ctx) = &event.process {
            format!("pid:{}", proc_ctx.pid)
        } else {
            format!("host:{}", event.host_id)
        };
        buckets.entry(key).or_default().push(event.clone());
    }
    buckets
        .into_iter()
        .map(|(correlation_key, events)| CorrelatedGroup {
            correlation_key,
            events,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use kwall_common::{EventId, FlowId, HostId, TimestampNs};
    use kwall_core::{EventCategory, EventSeverity};

    #[test]
    fn groups_security_and_observability_events_by_flow() -> Result<(), kwall_common::CommonError> {
        let flow = FlowId::new("flow-42")?;
        let ev1 = UnifiedEvent {
            schema_version: UnifiedEvent::CURRENT_SCHEMA_VERSION,
            event_id: EventId::new("e1")?,
            timestamp: TimestampNs::from_secs(1),
            host_id: HostId::new("h1")?,
            category: EventCategory::Network,
            severity: EventSeverity::High,
            summary: "unusual outbound".to_owned(),
            process: None,
            container_id: None,
            kubernetes: None,
            flow_id: Some(flow.clone()),
            security_context: None,
            trace_context: None,
        };
        let mut ev2 = ev1.clone();
        ev2.event_id = EventId::new("e2")?;
        ev2.category = EventCategory::Observability;
        ev2.severity = EventSeverity::Info;

        let groups = correlate_events(&[ev1, ev2]);
        assert_eq!(groups.len(), 1);
        assert_eq!(groups[0].correlation_key, "flow:flow-42");
        assert_eq!(groups[0].events.len(), 2);
        Ok(())
    }
}
