import { ChangeDetectionStrategy, Component, computed, input, signal } from '@angular/core';
import {
  ChartA11yMeta,
  SeriesDataset,
} from '../interfaces/chart.interfaces';
import { SEVERITY_COLORS } from '../scales/severity-scales';
import { computeMax } from '../utils/render.utils';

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
        @if (chartPoints().length === 0) {
          <p class="py-10 text-center text-xs text-kwall-muted">No time-series data available</p>
        } @else {
          <svg
            role="img"
            [attr.aria-label]="a11y().title + ': ' + a11y().description"
            viewBox="0 0 600 180"
            class="h-44 w-full"
          >
            @for (y of gridLines; track y) {
              <line
                x1="10"
                [attr.y1]="y"
                x2="590"
                [attr.y2]="y"
                stroke="var(--color-kwall-border)"
                stroke-width="1"
                stroke-dasharray="3 3"
              />
            }
            <polygon
              [attr.fill]="strokeColor()"
              fill-opacity="0.12"
              [attr.points]="areaPoints()"
            />
            <polyline
              fill="none"
              [attr.stroke]="strokeColor()"
              stroke-width="2"
              stroke-linejoin="round"
              stroke-linecap="round"
              [attr.points]="polylinePoints()"
            />
            @for (pt of chartPoints(); track pt.timestampMs) {
              <circle
                [attr.cx]="pt.x"
                [attr.cy]="pt.y"
                r="3"
                [attr.fill]="strokeColor()"
              >
                <title>{{ pt.timestampMs }}: {{ pt.value }}</title>
              </circle>
            }
          </svg>
        }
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
  protected readonly gridLines: ReadonlyArray<number> = [10, 50, 90, 130, 170];

  protected readonly chartPoints = computed<
    ReadonlyArray<{ timestampMs: number; value: number; x: number; y: number }>
  >(() => {
    const pts = this.series().points;
    if (pts.length === 0) {
      return [];
    }
    const maxVal = computeMax(
      pts.map((p) => Math.max(0, p.value)),
      1
    );
    const width = 580;
    const height = 160;
    const step = pts.length > 1 ? width / (pts.length - 1) : 0;
    return pts.map((p, idx) => {
      const safeVal = Number.isFinite(p.value) ? Math.max(0, p.value) : 0;
      return {
        timestampMs: p.timestampMs,
        value: safeVal,
        x: Number((pts.length === 1 ? 300 : 10 + idx * step).toFixed(1)),
        y: Number((170 - (safeVal / maxVal) * height).toFixed(1)),
      };
    });
  });

  protected readonly polylinePoints = computed<string>(() =>
    this.chartPoints()
      .map((p) => `${p.x},${p.y}`)
      .join(' ')
  );

  protected readonly areaPoints = computed<string>(() => {
    const pts = this.chartPoints();
    if (pts.length === 0) {
      return '';
    }
    const first = pts[0];
    const last = pts[pts.length - 1];
    const line = pts.map((p) => `${p.x},${p.y}`).join(' ');
    return `${first.x},170 ${line} ${last.x},170`;
  });
}
