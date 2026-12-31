/** Coalesce high-frequency D3 updates to animation frames to prevent UI jank. */
export function createRafCoalescer(render: () => void): () => void {
  const { schedule } = createCancellableRafCoalescer(render);
  return schedule;
}

/** Cancellable rAF coalescer safe for Angular component teardown and non-DOM contexts. */
export function createCancellableRafCoalescer(render: () => void): {
  schedule: () => void;
  cancel: () => void;
} {
  let frameId: number | null = null;
  const schedule = (): void => {
    if (frameId !== null) {
      return;
    }
    if (typeof window === 'undefined' || typeof window.requestAnimationFrame !== 'function') {
      render();
      return;
    }
    frameId = window.requestAnimationFrame(() => {
      frameId = null;
      render();
    });
  };
  const cancel = (): void => {
    if (frameId !== null && typeof window !== 'undefined' && typeof window.cancelAnimationFrame === 'function') {
      window.cancelAnimationFrame(frameId);
    }
    frameId = null;
  };
  return { schedule, cancel };
}

/** Stack-safe maximum helper (avoids `Math.max(...largeArray)` RangeError). */
export function computeMax(values: ReadonlyArray<number>, floor = 1): number {
  let max = floor;
  for (const value of values) {
    if (Number.isFinite(value) && value > max) {
      max = value;
    }
  }
  return max;
}

/** Nearest-rank percentile helper (`percentile` in 0..=100, ignoring non-finite values). */
export function computePercentile(values: ReadonlyArray<number>, percentile: number): number {
  const clean = values.filter((v) => Number.isFinite(v) && v >= 0).sort((a, b) => a - b);
  if (clean.length === 0) {
    return 0;
  }
  const p = Math.min(100, Math.max(0, percentile));
  const rank = Math.ceil((clean.length * p) / 100);
  const idx = Math.min(clean.length - 1, Math.max(0, rank - 1));
  return clean[idx];
}

/** Compute `p95` and `p99` tail latencies (in microseconds) from raw samples. */
export function computeLatencyPercentiles(
  samplesUs: ReadonlyArray<number>
): { readonly p95Us: number; readonly p99Us: number; readonly sampleCount: number } | null {
  const clean = samplesUs.filter((v) => Number.isFinite(v) && v >= 0).sort((a, b) => a - b);
  if (clean.length === 0) {
    return null;
  }
  const at = (p: number): number => {
    const rank = Math.ceil((clean.length * p) / 100);
    return clean[Math.min(clean.length - 1, Math.max(0, rank - 1))];
  };
  return {
    p95Us: at(95),
    p99Us: at(99),
    sampleCount: clean.length,
  };
}
