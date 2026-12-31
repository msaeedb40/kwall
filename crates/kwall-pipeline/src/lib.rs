//! Unified, bounded, backpressure-aware event pipeline for kWALL.
//!
//! Splits incoming kernel/user-space events into Security, Observability, Analytics,
//! and Audit sinks with explicit prioritization, filtering, sampling, and drop counters.
//!
//! All numeric counters, capacities, and sample rates use fixed-width integers.

use kwall_common::HostId;
use kwall_core::{
    CoreError, EventCategory, EventExporter, EventSeverity, KubernetesContext, UnifiedEvent,
};
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use thiserror::Error;

/// Downstream pipeline sink classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SinkKind {
    Security,
    Observability,
    Analytics,
    Audit,
}

/// Filtering and sampling policy applied per sink to prevent high-volume log spam.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SinkFilter {
    pub sink: SinkKind,
    pub min_severity: EventSeverity,
    /// Empty means accept all categories.
    pub categories: Vec<EventCategory>,
    /// Keep 1 out of every `sample_every` non-critical events (1 = keep all).
    pub sample_every: u32,
}

impl SinkFilter {
    pub fn accepts(&self, event: &UnifiedEvent, sequence: u64) -> bool {
        if event.severity < self.min_severity {
            return false;
        }
        if !self.categories.is_empty() && !self.categories.contains(&event.category) {
            return false;
        }
        // Never sample away High or Critical security events.
        if event.severity >= EventSeverity::High {
            return true;
        }
        let rate = u64::from(self.sample_every.max(1));
        sequence % rate == 0
    }
}

/// Snapshot of bounded queue & fan-out counters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PipelineStats {
    pub enqueued: u64,
    pub processed: u64,
    pub dropped_low_priority: u64,
    pub dropped_backpressure: u64,
    pub evicted_for_critical: u64,
    pub queue_depth: u32,
    pub queue_capacity: u32,
}

/// Errors produced by the unified pipeline.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum PipelineError {
    #[error("pipeline capacity must be greater than zero")]
    InvalidCapacity,
    #[error("bounded queue rejected event (capacity: {capacity})")]
    Backpressure { capacity: u32 },
    #[error("pipeline internal lock poisoned")]
    LockPoisoned,
    #[error("sink export failed: {0}")]
    ExportFailed(String),
}

/// Prioritized, bounded event queue that sheds low-priority telemetry before
/// ever dropping `High`/`Critical` security events.
#[derive(Debug)]
pub struct BoundedEventQueue {
    capacity: u32,
    prioritize_security: bool,
    inner: Mutex<VecDeque<UnifiedEvent>>,
    enqueued: AtomicU64,
    processed: AtomicU64,
    dropped_low_priority: AtomicU64,
    dropped_backpressure: AtomicU64,
    evicted_for_critical: AtomicU64,
}

impl BoundedEventQueue {
    pub fn new(capacity: u32, prioritize_security: bool) -> Result<Self, PipelineError> {
        if capacity == 0 {
            return Err(PipelineError::InvalidCapacity);
        }
        Ok(Self {
            capacity,
            prioritize_security,
            inner: Mutex::new(VecDeque::with_capacity(capacity as usize)),
            enqueued: AtomicU64::new(0),
            processed: AtomicU64::new(0),
            dropped_low_priority: AtomicU64::new(0),
            dropped_backpressure: AtomicU64::new(0),
            evicted_for_critical: AtomicU64::new(0),
        })
    }

    /// Attempt to enqueue an event according to bounded backpressure and priority rules.
    pub fn push(&self, event: UnifiedEvent) -> Result<(), PipelineError> {
        let mut guard = self.inner.lock().map_err(|_| PipelineError::LockPoisoned)?;
        let cap = self.capacity as usize;
        if guard.len() >= cap {
            if self.prioritize_security && event.severity >= EventSeverity::High {
                // Evict the oldest low-priority event to preserve critical security visibility.
                if let Some(pos) = guard.iter().position(|e| e.severity < EventSeverity::High) {
                    guard.remove(pos);
                    self.evicted_for_critical.fetch_add(1, Ordering::Relaxed);
                } else {
                    self.dropped_backpressure.fetch_add(1, Ordering::Relaxed);
                    return Err(PipelineError::Backpressure {
                        capacity: self.capacity,
                    });
                }
            } else {
                self.dropped_low_priority.fetch_add(1, Ordering::Relaxed);
                return Err(PipelineError::Backpressure {
                    capacity: self.capacity,
                });
            }
        }
        guard.push_back(event);
        self.enqueued.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    /// Drain up to `max_events` from the front of the queue.
    pub fn drain_batch(&self, max_events: u32) -> Result<Vec<UnifiedEvent>, PipelineError> {
        let mut guard = self.inner.lock().map_err(|_| PipelineError::LockPoisoned)?;
        let count = (max_events as usize).min(guard.len());
        let mut batch = Vec::with_capacity(count);
        for _ in 0..count {
            if let Some(ev) = guard.pop_front() {
                batch.push(ev);
            }
        }
        self.processed
            .fetch_add(u64::try_from(batch.len()).unwrap_or(0), Ordering::Relaxed);
        Ok(batch)
    }

    pub fn stats(&self) -> Result<PipelineStats, PipelineError> {
        let depth = self
            .inner
            .lock()
            .map_err(|_| PipelineError::LockPoisoned)?
            .len();
        Ok(PipelineStats {
            enqueued: self.enqueued.load(Ordering::Relaxed),
            processed: self.processed.load(Ordering::Relaxed),
            dropped_low_priority: self.dropped_low_priority.load(Ordering::Relaxed),
            dropped_backpressure: self.dropped_backpressure.load(Ordering::Relaxed),
            evicted_for_critical: self.evicted_for_critical.load(Ordering::Relaxed),
            queue_depth: u32::try_from(depth).unwrap_or(u32::MAX),
            queue_capacity: self.capacity,
        })
    }
}

/// Static host & optional Kubernetes metadata enricher.
#[derive(Debug, Clone)]
pub struct MetadataEnricher {
    pub host_id: HostId,
    pub kubernetes: Option<KubernetesContext>,
}

impl MetadataEnricher {
    pub fn enrich(&self, mut event: UnifiedEvent) -> UnifiedEvent {
        event.host_id = self.host_id.clone();
        if event.kubernetes.is_none() {
            event.kubernetes = self.kubernetes.clone();
        }
        event
    }
}

struct RegisteredSink {
    filter: SinkFilter,
    exporter: Arc<dyn EventExporter>,
    sequence: AtomicU64,
}

/// Unified fan-out dispatcher routing enriched events to multiple typed sinks.
#[derive(Default)]
pub struct EventFanOut {
    sinks: Vec<RegisteredSink>,
}

impl std::fmt::Debug for EventFanOut {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let names: Vec<SinkKind> = self.sinks.iter().map(|s| s.filter.sink).collect();
        f.debug_struct("EventFanOut")
            .field("sinks", &names)
            .finish()
    }
}

impl EventFanOut {
    pub fn new() -> Self {
        Self { sinks: Vec::new() }
    }

    pub fn register(&mut self, filter: SinkFilter, exporter: Arc<dyn EventExporter>) {
        self.sinks.push(RegisteredSink {
            filter,
            exporter,
            sequence: AtomicU64::new(0),
        });
    }

    /// Filter, sample, and export a batch of events to every registered sink.
    pub fn dispatch(&self, events: &[UnifiedEvent]) -> Result<(), PipelineError> {
        for sink in &self.sinks {
            let mut matched = Vec::new();
            for event in events {
                let seq = sink.sequence.fetch_add(1, Ordering::Relaxed);
                if sink.filter.accepts(event, seq) {
                    matched.push(event.clone());
                }
            }
            if !matched.is_empty() {
                sink.exporter
                    .export(&matched)
                    .map_err(|e: CoreError| PipelineError::ExportFailed(e.to_string()))?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kwall_common::{EventId, TimestampNs};

    #[derive(Default)]
    struct RecordingExporter {
        events: Mutex<Vec<UnifiedEvent>>,
    }

    impl EventExporter for RecordingExporter {
        fn export(&self, events: &[UnifiedEvent]) -> Result<(), CoreError> {
            let mut guard = self
                .events
                .lock()
                .map_err(|_| CoreError::ExportError("lock poisoned".to_owned()))?;
            guard.extend_from_slice(events);
            Ok(())
        }
    }

    fn make_event(
        id: &str,
        category: EventCategory,
        severity: EventSeverity,
    ) -> Result<UnifiedEvent, kwall_common::CommonError> {
        Ok(UnifiedEvent {
            schema_version: UnifiedEvent::CURRENT_SCHEMA_VERSION,
            event_id: EventId::new(id)?,
            timestamp: TimestampNs::from_secs(100),
            host_id: HostId::new("node-1")?,
            category,
            severity,
            summary: format!("event {id}"),
            process: None,
            container_id: None,
            kubernetes: None,
            flow_id: None,
            security_context: None,
            trace_context: None,
        })
    }

    #[test]
    fn critical_event_evicts_low_priority_under_pressure() -> Result<(), Box<dyn std::error::Error>>
    {
        let queue = BoundedEventQueue::new(2, true)?;
        queue.push(make_event(
            "low-1",
            EventCategory::Observability,
            EventSeverity::Info,
        )?)?;
        queue.push(make_event(
            "low-2",
            EventCategory::Observability,
            EventSeverity::Info,
        )?)?;

        queue.push(make_event(
            "crit-1",
            EventCategory::Threat,
            EventSeverity::Critical,
        )?)?;
        let stats = queue.stats()?;
        assert_eq!(stats.evicted_for_critical, 1);
        assert_eq!(stats.queue_depth, 2);

        let batch = queue.drain_batch(2)?;
        assert_eq!(batch.len(), 2);
        assert_eq!(batch[1].severity, EventSeverity::Critical);
        Ok(())
    }

    #[test]
    fn fanout_filters_and_never_samples_high_severity() -> Result<(), Box<dyn std::error::Error>> {
        let sec_exporter = Arc::new(RecordingExporter::default());
        let mut fanout = EventFanOut::new();
        fanout.register(
            SinkFilter {
                sink: SinkKind::Security,
                min_severity: EventSeverity::Info,
                categories: vec![EventCategory::Threat, EventCategory::Network],
                sample_every: 10,
            },
            sec_exporter.clone(),
        );

        let events = vec![
            make_event("obs-1", EventCategory::Observability, EventSeverity::Info)?,
            make_event("net-1", EventCategory::Network, EventSeverity::Info)?,
            make_event("thr-1", EventCategory::Threat, EventSeverity::Critical)?,
        ];
        fanout.dispatch(&events)?;

        let recorded = sec_exporter.events.lock().map_err(|_| "poisoned")?;
        assert_eq!(recorded.len(), 1);
        assert_eq!(recorded[0].event_id.as_str(), "thr-1");
        Ok(())
    }
}
