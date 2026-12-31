use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LatencyBucket {
    pub upper_bound_us: u64,
    pub count: u64,
}

/// Tail latency summary expressed in microseconds using fixed-width `u64` values.
/// kWALL reports `p95` and `p99` rather than averages to preserve visibility into tail spikes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct LatencyPercentiles {
    pub p95_us: u64,
    pub p99_us: u64,
    pub sample_count: u64,
}

impl LatencyPercentiles {
    /// Compute nearest-rank `p95` and `p99` from raw microsecond samples.
    pub fn from_samples(samples_us: &[u64]) -> Option<Self> {
        if samples_us.is_empty() {
            return None;
        }
        let mut sorted = samples_us.to_vec();
        sorted.sort_unstable();
        let total = u64::try_from(sorted.len()).ok()?;
        let p95_idx = usize::try_from(nearest_rank_index(total, 95)).ok()?;
        let p99_idx = usize::try_from(nearest_rank_index(total, 99)).ok()?;
        Some(Self {
            p95_us: *sorted.get(p95_idx)?,
            p99_us: *sorted.get(p99_idx)?,
            sample_count: total,
        })
    }

    /// Compute `p95` and `p99` upper bounds from non-cumulative latency histogram buckets.
    pub fn from_buckets(buckets: &[LatencyBucket]) -> Option<Self> {
        let mut sorted: Vec<&LatencyBucket> = buckets.iter().filter(|b| b.count > 0).collect();
        if sorted.is_empty() {
            return None;
        }
        sorted.sort_unstable_by_key(|b| b.upper_bound_us);
        let total = sorted
            .iter()
            .fold(0u64, |acc, b| acc.saturating_add(b.count));
        if total == 0 {
            return None;
        }
        let p95_rank = nearest_rank(total, 95);
        let p99_rank = nearest_rank(total, 99);
        let mut cumulative = 0u64;
        let mut p95_us = None;
        let mut p99_us = None;
        for bucket in sorted {
            cumulative = cumulative.saturating_add(bucket.count);
            if p95_us.is_none() && cumulative >= p95_rank {
                p95_us = Some(bucket.upper_bound_us);
            }
            if p99_us.is_none() && cumulative >= p99_rank {
                p99_us = Some(bucket.upper_bound_us);
            }
            if p95_us.is_some() && p99_us.is_some() {
                break;
            }
        }
        Some(Self {
            p95_us: p95_us?,
            p99_us: p99_us?,
            sample_count: total,
        })
    }
}

/// 1-based nearest-rank position: `ceil(total * percentile / 100)`.
fn nearest_rank(total: u64, percentile: u64) -> u64 {
    let numerator = u128::from(total).saturating_mul(u128::from(percentile));
    let rank = numerator.div_ceil(100);
    let clamped = rank.max(1).min(u128::from(total));
    u64::try_from(clamped).unwrap_or(total)
}

/// 0-based index corresponding to `nearest_rank(total, percentile)`.
fn nearest_rank_index(total: u64, percentile: u64) -> u64 {
    nearest_rank(total, percentile).saturating_sub(1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn computes_p95_and_p99_from_samples() {
        let samples: Vec<u64> = (1..=100).map(|n| n * 10).collect();
        let pct = LatencyPercentiles::from_samples(&samples);
        assert_eq!(
            pct,
            Some(LatencyPercentiles {
                p95_us: 950,
                p99_us: 990,
                sample_count: 100,
            })
        );
        assert_eq!(LatencyPercentiles::from_samples(&[]), None);
    }

    #[test]
    fn computes_p95_and_p99_from_buckets() {
        let buckets = vec![
            LatencyBucket {
                upper_bound_us: 1_000,
                count: 50,
            },
            LatencyBucket {
                upper_bound_us: 250,
                count: 45,
            },
            LatencyBucket {
                upper_bound_us: 5_000,
                count: 4,
            },
            LatencyBucket {
                upper_bound_us: 20_000,
                count: 1,
            },
        ];
        let pct = LatencyPercentiles::from_buckets(&buckets);
        assert_eq!(
            pct,
            Some(LatencyPercentiles {
                p95_us: 1_000,
                p99_us: 5_000,
                sample_count: 100,
            })
        );
        assert_eq!(LatencyPercentiles::from_buckets(&[]), None);
    }
}
