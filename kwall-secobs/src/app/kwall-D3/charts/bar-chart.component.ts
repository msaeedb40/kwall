import { ChangeDetectionStrategy, Component, computed, input } from '@angular/core';
import { BarDatum, ChartA11yMeta } from '../interfaces/chart.interfaces';
import { SEVERITY_COLORS } from '../scales/severity-scales';
import { computeMax } from '../utils/render.utils';

@Component({
  selector: 'kwall-bar-chart',
  standalone: true,
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <figure class="kwall-card">
      <figcaption class="mb-2 text-sm font-semibold text-kwall-text">{{ a11y().title }}</figcaption>
      @if (layout().length === 0) {
        <p class="py-10 text-center text-xs text-kwall-muted">No data available</p>
      } @else {
        <svg
          role="img"
          [attr.aria-label]="a11y().title + ': ' + a11y().description"
          viewBox="0 0 600 180"
          class="h-44 w-full"
        >
          <line
            x1="20"
            y1="165"
            x2="580"
            y2="165"
            stroke="var(--color-kwall-border)"
            stroke-width="1"
          />
          @for (bar of layout(); track bar.label) {
            <rect
              [attr.x]="bar.x"
              [attr.y]="bar.y"
              [attr.width]="bar.width"
              [attr.height]="bar.height"
              [attr.fill]="bar.color"
              rx="3"
            >
              <title>{{ bar.label }}: {{ bar.value }}</title>
            </rect>
          }
        </svg>
      }
    </figure>
  `,
})
export class BarChartComponent {
  readonly data = input.required<ReadonlyArray<BarDatum>>();
  readonly a11y = input.required<ChartA11yMeta>();

  protected readonly layout = computed(() => {
    const items = this.data();
    if (items.length === 0) {
      return [];
    }
    const maxVal = computeMax(
      items.map((d) => Math.max(0, d.value)),
      1
    );
    const slot = 560 / items.length;
    const width = Math.max(8, slot * 0.7);
    return items.map((d, idx) => {
      const safeVal = Number.isFinite(d.value) ? Math.max(0, d.value) : 0;
      const height = Math.max(2, (safeVal / maxVal) * 150);
      return {
        label: d.label,
        value: safeVal,
        color: d.color ?? SEVERITY_COLORS.info,
        x: 20 + idx * slot + (slot - width) / 2,
        y: 165 - height,
        width,
        height,
      };
    });
  });
}
