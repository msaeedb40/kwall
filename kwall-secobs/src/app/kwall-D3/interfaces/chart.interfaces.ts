export interface ChartMargin {
  readonly top: number;
  readonly right: number;
  readonly bottom: number;
  readonly left: number;
}

export interface ChartDimensions {
  readonly width: number;
  readonly height: number;
  readonly margin: ChartMargin;
}

export interface ChartA11yMeta {
  readonly title: string;
  readonly description: string;
}

export interface TimeSeriesPoint {
  readonly timestampMs: number;
  readonly value: number;
}

export interface SeriesDataset {
  readonly id: string;
  readonly label: string;
  readonly points: ReadonlyArray<TimeSeriesPoint>;
}

export interface TopologyNode {
  readonly id: string;
  readonly label: string;
  readonly kind: 'host' | 'pod' | 'service' | 'process' | 'external';
  readonly riskScore: number;
}

export interface TopologyEdge {
  readonly source: string;
  readonly target: string;
  readonly bytes: number;
  readonly blocked: boolean;
}

export interface BarDatum {
  readonly label: string;
  readonly value: number;
  readonly color?: string;
}

export interface HeatmapCell {
  readonly row: string;
  readonly col: string;
  readonly value: number;
}

/** Tail latency summary in microseconds (`p95` and `p99`, never raw averages). */
export interface LatencyPercentiles {
  readonly p95Us: number;
  readonly p99Us: number;
  readonly sampleCount: number;
}
