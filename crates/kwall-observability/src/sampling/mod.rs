use kwall_core::{EventSeverity, UnifiedEvent};

/// Deterministic sampler that never drops `High`/`Critical` security events.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AdaptiveSampler {
    pub every_n: u32,
}

impl AdaptiveSampler {
    pub fn keep(&self, event: &UnifiedEvent, sequence: u64) -> bool {
        if event.severity >= EventSeverity::High {
            return true;
        }
        let n = u64::from(self.every_n.max(1));
        sequence % n == 0
    }
}
