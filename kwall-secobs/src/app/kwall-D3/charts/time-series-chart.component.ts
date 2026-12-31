import { ChangeDetectionStrategy, Component, computed, input, signal } from '@angular/core';
import {
  ChartA11yMeta,
  SeriesDataset,
} from '../interfaces/chart.interfaces';
import { SEVERITY_COLORS } from '../scales/severity-scales';

/**
 * Reusable accessible SVG time-series chart with optional screen-reader table fallback.
 * Pure Signal-computed geometry — zero DOM mutation leaks and strictly typed.
 */
@Component({
  selector: 'kwall-time-series-chart',
  standalone: true,
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <figure class="rounded-lg border border-kwall-border bg-kwall-surface p-4">
      <div class="mb-2 flex items-center justify-between gap-2">
        <figcaption class="text-sm font-semibold text-kwall-text">{{ a11y().title }}</figcaption>
        <button
          type="button"
          class="rounded border border-kwall-border px-2 py-1 text-xs text-kwall-muted hover:text-kwall-text"
          (click)="showTable.set(!showTable())"
          [attr.aria-expanded]="showTable()"
        >
          {{ showTable() ? 'Show Chart' : 'Show Data Table' }}
        </button>
      </div>

      @if (!showTable()) {
        <svg
          role="img"
          [attr.aria-label]="a11y().title + ': ' + a11y().description"
          viewBox="0 0 600 180"
          class="h-44 w-full"
        >
          <polyline
            fill="none"
            [attr.stroke]="strokeColor()"
            stroke-width="2"
            [attr.points]="polylinePoints()"
          />
        </svg>
      } @else {
        <div class="max-h-44 overflow-auto">
          <table class="w-full text-left text-xs text-kwall-text">
            <thead>
              <tr class="border-b border-kwall-border text-kwall-muted">
                <th class="py-1 pr-4">Timestamp</th>
                <th class="py-1">Value</th>
              </tr>
            </thead>
            <tbody>
              @for (pt of series().points; track pt.timestampMs) {
                <tr class="border-b border-kwall-border/50">
                  <td class="py-1 pr-4">{{ pt.timestampMs }}</td>
                  <td class="py-1">{{ pt.value }}</td>
                </tr>
              }
            </tbody>
          </table>
        </div>
      }
    </figure>
  `,
})
export class TimeSeriesChartComponent {
  readonly series = input.required<SeriesDataset>();
  readonly a11y = input.required<ChartA11yMeta>();
  readonly strokeColor = input<string>(SEVERITY_COLORS.info);

  protected readonly showTable = signal<boolean>(false);

  protected readonly polylinePoints = computed<string>(() => {
    const pts = this.series().points;
    if (pts.length === 0) {
      return '';
    }
    const maxVal = Math.max(...pts.map((p) => p.value), 1);
    const width = 580;
    const height = 160;
    const step = pts.length > 1 ? width / (pts.length - 1) : 0;
    return pts
      .map((p, idx) => {
        const x = 10 + idx * step;
        const y = 170 - (p.value / maxVal) * height;
        return `${x.toFixed(1)},${y.toFixed(1)}`;
      })
      .join(' ');
  });
}
