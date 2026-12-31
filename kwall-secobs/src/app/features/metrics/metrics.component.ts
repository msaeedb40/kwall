import { ChangeDetectionStrategy, Component, computed, signal } from '@angular/core';
import { computeLatencyPercentiles } from '../../kwall-D3/utils/render.utils';
import { ModuleViewComponent } from '../../shared/components/module-view.component';
import { DurationPipe } from '../../shared/pipes/duration.pipe';

@Component({
  selector: 'kwall-metrics',
  standalone: true,
  imports: [ModuleViewComponent, DurationPipe],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <div class="space-y-6">
      <section aria-labelledby="latency-percentiles-heading" class="grid grid-cols-1 gap-4 sm:grid-cols-2">
        <h2 id="latency-percentiles-heading" class="sr-only">Latency Percentiles</h2>
        <div class="kwall-card">
          <p class="text-xs text-kwall-muted">p95 Latency</p>
          <p class="tabular-metrics mt-1 text-2xl font-semibold text-kwall-text">
            {{ (percentiles()?.p95Us ?? 0) | kwallDuration }}
          </p>
          <p class="mt-1 text-[11px] text-kwall-muted">
            95th percentile · {{ percentiles()?.sampleCount ?? 0 }} samples
          </p>
        </div>
        <div class="kwall-card">
          <p class="text-xs text-kwall-muted">p99 Latency</p>
          <p class="tabular-metrics mt-1 text-2xl font-semibold text-kwall-text">
            {{ (percentiles()?.p99Us ?? 0) | kwallDuration }}
          </p>
          <p class="mt-1 text-[11px] text-kwall-muted">
            99th percentile · {{ percentiles()?.sampleCount ?? 0 }} samples
          </p>
        </div>
      </section>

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
}
