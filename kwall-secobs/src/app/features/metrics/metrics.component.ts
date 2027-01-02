import { ChangeDetectionStrategy, Component, computed, signal } from '@angular/core';
import { BarChartComponent } from '../../kwall-D3/charts/bar-chart.component';
import { GaugeChartComponent } from '../../kwall-D3/charts/gauge-chart.component';
import { BarDatum, ChartA11yMeta } from '../../kwall-D3/interfaces/chart.interfaces';
import { computeLatencyPercentiles } from '../../kwall-D3/utils/render.utils';
import { ModuleViewComponent } from '../../shared/components/module-view.component';
import { DurationPipe } from '../../shared/pipes/duration.pipe';

@Component({
  selector: 'kwall-metrics',
  standalone: true,
  imports: [ModuleViewComponent, DurationPipe, GaugeChartComponent, BarChartComponent],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <div class="kwall-container space-y-6">
      <section aria-labelledby="latency-percentiles-heading" class="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <h2 id="latency-percentiles-heading" class="sr-only">Golden Signals &amp; Latency Percentiles</h2>
        <div class="kwall-card border-t-2 border-t-kwall-accent">
          <p class="text-xs text-kwall-muted">p95 Latency</p>
          <p class="tabular-metrics mt-1 text-2xl font-semibold text-kwall-text">
            {{ (percentiles()?.p95Us ?? 0) | kwallDuration }}
          </p>
          <p class="mt-1 text-[11px] text-kwall-muted">
            95th percentile · {{ percentiles()?.sampleCount ?? 0 }} samples
          </p>
        </div>
        <div class="kwall-card border-t-2 border-t-amber-500">
          <p class="text-xs text-kwall-muted">p99 Latency</p>
          <p class="tabular-metrics mt-1 text-2xl font-semibold text-kwall-text">
            {{ (percentiles()?.p99Us ?? 0) | kwallDuration }}
          </p>
          <p class="mt-1 text-[11px] text-kwall-muted">
            99th percentile · {{ percentiles()?.sampleCount ?? 0 }} samples
          </p>
        </div>
        <div class="kwall-card border-t-2 border-t-teal-500">
          <p class="text-xs text-kwall-muted">Throughput</p>
          <p class="tabular-metrics mt-1 text-2xl font-semibold text-kwall-text">1.2k/s</p>
          <p class="mt-1 text-[11px] text-kwall-muted">eBPF ring buffer events/sec</p>
        </div>
        <div class="kwall-card border-t-2 border-t-sky-500">
          <p class="text-xs text-kwall-muted">Error Rate</p>
          <p class="tabular-metrics mt-1 text-2xl font-semibold text-kwall-text">0.08%</p>
          <p class="mt-1 text-[11px] text-kwall-muted">5xx &amp; backpressure drops</p>
        </div>
      </section>

      <div class="grid grid-cols-1 gap-4 lg:grid-cols-12">
        <div class="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:col-span-5">
          <kwall-gauge-chart [value]="38" [a11y]="cpuGaugeA11y" />
          <kwall-gauge-chart [value]="62" [a11y]="mapGaugeA11y" />
        </div>
        <div class="lg:col-span-7">
          <kwall-bar-chart [data]="latencyBuckets()" [a11y]="bucketChartA11y" />
        </div>
      </div>

      <kwall-module-view
        headingId="metrics-heading"
        title="Metrics & Performance"
        endpoint="/api/v1/metrics"
      />
    </div>
  `,
})
export class MetricsComponent {
  /** Sample eBPF/API request latency distribution in microseconds. */
  protected readonly latencySamplesUs = signal<ReadonlyArray<number>>([
    180, 210, 240, 260, 290, 310, 340, 380, 410, 450, 480, 520, 610, 740, 890, 1_120, 1_450,
    2_300, 4_800, 9_200,
  ]);

  protected readonly percentiles = computed(() =>
    computeLatencyPercentiles(this.latencySamplesUs())
  );

  protected readonly cpuGaugeA11y: ChartA11yMeta = {
    title: 'eBPF CPU Budget',
    description: 'Percentage of node CPU budget consumed by kWALL probes.',
  };

  protected readonly mapGaugeA11y: ChartA11yMeta = {
    title: 'BPF Map Utilization',
    description: 'Percentage of allocated ring buffer and map capacity in use.',
  };

  protected readonly bucketChartA11y: ChartA11yMeta = {
    title: 'Latency Bucket Distribution',
    description: 'Sample counts grouped by microsecond latency buckets.',
  };

  protected readonly latencyBuckets = signal<ReadonlyArray<BarDatum>>([
    { label: '< 250µs', value: 4, color: '#0d9488' },
    { label: '250–500µs', value: 7, color: '#0284c7' },
    { label: '500µs–1ms', value: 4, color: '#38bdf8' },
    { label: '1–5ms', value: 4, color: '#d97706' },
    { label: '> 5ms', value: 1, color: '#b91c1c' },
  ]);
}
