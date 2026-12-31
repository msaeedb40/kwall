import { ChangeDetectionStrategy, Component, computed, input } from '@angular/core';
import { ChartA11yMeta } from '../interfaces/chart.interfaces';
import { SEVERITY_COLORS } from '../scales/severity-scales';

@Component({
  selector: 'kwall-gauge-chart',
  standalone: true,
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <figure class="kwall-card flex flex-col items-center">
      <figcaption class="mb-2 self-start text-sm font-semibold text-kwall-text">
        {{ a11y().title }}
      </figcaption>
      <svg
        role="img"
        [attr.aria-label]="a11y().title + ': ' + clamped() + '%'"
        viewBox="0 0 120 120"
        class="h-28 w-28"
      >
        <circle
          cx="60"
          cy="60"
          r="48"
          fill="none"
          stroke="var(--color-kwall-border)"
          stroke-width="12"
        />
        <circle
          cx="60"
          cy="60"
          r="48"
          fill="none"
          [attr.stroke]="arcColor()"
          stroke-width="12"
          stroke-linecap="round"
          [attr.stroke-dasharray]="circumference"
          [attr.stroke-dashoffset]="dashOffset()"
          transform="rotate(-90 60 60)"
          style="transition: stroke-dashoffset 200ms ease, stroke 200ms ease"
        />
        <text
          x="60"
          y="65"
          text-anchor="middle"
          class="tabular-metrics fill-kwall-text text-lg font-semibold"
        >
          {{ clamped() }}%
        </text>
      </svg>
    </figure>
  `,
})
export class GaugeChartComponent {
  readonly value = input.required<number>();
  readonly a11y = input.required<ChartA11yMeta>();

  protected readonly circumference = 2 * Math.PI * 48;

  protected readonly clamped = computed<number>(() => {
    const raw = this.value();
    if (!Number.isFinite(raw)) {
      return 0;
    }
    return Math.round(Math.min(100, Math.max(0, raw)));
  });

  protected readonly dashOffset = computed<number>(
    () => this.circumference * (1 - this.clamped() / 100)
  );

  protected readonly arcColor = computed<string>(() => {
    const v = this.clamped();
    if (v >= 85) {
      return SEVERITY_COLORS.critical;
    }
    if (v >= 65) {
      return SEVERITY_COLORS.medium;
    }
    return SEVERITY_COLORS.low;
  });
}
