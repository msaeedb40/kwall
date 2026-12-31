import { ChangeDetectionStrategy, Component, computed, input } from '@angular/core';
import { ChartA11yMeta, HeatmapCell } from '../interfaces/chart.interfaces';
import { SEVERITY_COLORS } from '../scales/severity-scales';
import { computeMax } from '../utils/render.utils';

@Component({
  selector: 'kwall-heatmap-chart',
  standalone: true,
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <figure class="kwall-card">
      <figcaption class="mb-2 text-sm font-semibold text-kwall-text">{{ a11y().title }}</figcaption>
      @if (styledCells().length === 0) {
        <p class="py-8 text-center text-xs text-kwall-muted">No heatmap data available</p>
      } @else {
        <div
          role="img"
          [attr.aria-label]="a11y().title + ': ' + a11y().description"
          class="grid gap-1"
          [style.grid-template-columns]="'repeat(' + cols() + ', minmax(0, 1fr))'"
        >
          @for (cell of styledCells(); track cell.row + ':' + cell.col) {
            <div
              class="h-7 rounded-sm"
              [style.background-color]="cell.bg"
              [attr.title]="cell.row + ' / ' + cell.col + ': ' + cell.value"
              [attr.aria-label]="cell.row + ' ' + cell.col + ': ' + cell.value"
            ></div>
          }
        </div>
      }
    </figure>
  `,
})
export class HeatmapChartComponent {
  readonly cells = input.required<ReadonlyArray<HeatmapCell>>();
  readonly a11y = input.required<ChartA11yMeta>();

  protected readonly cols = computed<number>(() => {
    const unique = new Set(this.cells().map((c) => c.col));
    return Math.max(unique.size, 1);
  });

  protected readonly styledCells = computed(() => {
    const items = this.cells();
    if (items.length === 0) {
      return [];
    }
    const maxVal = computeMax(
      items.map((c) => Math.max(0, c.value)),
      1
    );
    return items.map((c) => {
      const safeVal = Number.isFinite(c.value) ? Math.max(0, c.value) : 0;
      const ratio = safeVal / maxVal;
      const bg =
        safeVal === 0
          ? 'var(--color-kwall-border)'
          : ratio >= 0.75
            ? SEVERITY_COLORS.critical
            : ratio >= 0.5
              ? SEVERITY_COLORS.high
              : ratio >= 0.25
                ? SEVERITY_COLORS.medium
                : SEVERITY_COLORS.low;
      return { ...c, value: safeVal, bg };
    });
  });
}
