//! XDR cross-domain incident creation, deduplication, and lifecycle transitions.

use kwall_common::{IncidentId, TimestampNs};
use kwall_core::EventSeverity;
use kwall_storage::{IncidentRecord, IncidentStatus};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Active XDR incident store keyed by deduplication key.
#[derive(Debug, Default, Serialize, Deserialize)]
pub struct XdrEngine {
    by_dedup_key: BTreeMap<String, IncidentRecord>,
    next_seq: u64,
}

impl XdrEngine {
    pub fn new() -> Self {
        Self::default()
    }

    /// Create or deduplicate an incident for `dedup_key`.
    pub fn ingest(
        &mut self,
        dedup_key: &str,
        title: &str,
        severity: EventSeverity,
        now: TimestampNs,
    ) -> Result<IncidentRecord, kwall_common::CommonError> {
        if let Some(existing) = self.by_dedup_key.get_mut(dedup_key) {
            if severity > existing.severity {
                existing.severity = severity;
            }
            existing.updated_at = now;
            return Ok(existing.clone());
        }
        self.next_seq = self.next_seq.saturating_add(1);
        let incident = IncidentRecord {
            incident_id: IncidentId::new(format!("inc-{}", self.next_seq))?,
            title: title.to_owned(),
            severity,
            status: IncidentStatus::Open,
            created_at: now,
            updated_at: now,
        };
        self.by_dedup_key
            .insert(dedup_key.to_owned(), incident.clone());
        Ok(incident)
    }

    /// Transition an incident's lifecycle status.
    pub fn transition(
        &mut self,
        dedup_key: &str,
        status: IncidentStatus,
        now: TimestampNs,
    ) -> Option<IncidentRecord> {
        let inc = self.by_dedup_key.get_mut(dedup_key)?;
        inc.status = status;
        inc.updated_at = now;
        Some(inc.clone())
    }

    pub fn count(&self) -> u64 {
        u64::try_from(self.by_dedup_key.len()).unwrap_or(u64::MAX)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deduplicates_and_transitions_incidents() -> Result<(), kwall_common::CommonError> {
        let mut xdr = XdrEngine::new();
        let first = xdr.ingest(
            "flow:42",
            "Suspicious egress",
            EventSeverity::Medium,
            TimestampNs::from_secs(1),
        )?;
        let second = xdr.ingest(
            "flow:42",
            "Suspicious egress",
            EventSeverity::High,
            TimestampNs::from_secs(2),
        )?;
        assert_eq!(xdr.count(), 1);
        assert_eq!(first.incident_id, second.incident_id);
        assert_eq!(second.severity, EventSeverity::High);

        let updated = xdr.transition(
            "flow:42",
            IncidentStatus::Contained,
            TimestampNs::from_secs(3),
        );
        assert_eq!(updated.map(|i| i.status), Some(IncidentStatus::Contained));
        Ok(())
    }
}
