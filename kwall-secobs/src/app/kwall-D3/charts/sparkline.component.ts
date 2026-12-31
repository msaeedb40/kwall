import { ChangeDetectionStrategy, Component, computed, input } from '@angular/core';
import { SEVERITY_COLORS } from '../scales/severity-scales';
import { computeMax } from '../utils/render.utils';

@Component({
  selector: 'kwall-sparkline',
  standalone: true,
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <svg
      role="img"
      [attr.aria-label]="label()"
      viewBox="0 0 120 32"
      class="h-8 w-28"
    >
      @if (coords().length > 1) {
        <polyline
          fill="none"
          [attr.stroke]="color()"
          stroke-width="2"
          stroke-linejoin="round"
          stroke-linecap="round"
          [attr.points]="points()"
        />
      }
      @if (lastPoint(); as pt) {
        <circle [attr.cx]="pt.x" [attr.cy]="pt.y" r="2.5" [attr.fill]="color()" />
      }
    </svg>
  `,
})
export class SparklineComponent {
  readonly values = input.required<ReadonlyArray<number>>();
  readonly label = input<string>('Trend sparkline');
  readonly color = input<string>(SEVERITY_COLORS.info);

  protected readonly coords = computed<ReadonlyArray<{ x: number; y: number }>>(() => {
    const vals = this.values();
    if (vals.length === 0) {
      return [];
    }
    const maxVal = computeMax(
      vals.map((v) => Math.max(0, v)),
      1
    );
    const step = vals.length > 1 ? 116 / (vals.length - 1) : 0;
    return vals.map((v, idx) => {
      const safeVal = Number.isFinite(v) ? Math.max(0, v) : 0;
      return {
        x: Number((vals.length === 1 ? 60 : 2 + idx * step).toFixed(1)),
        y: Number((30 - (safeVal / maxVal) * 26).toFixed(1)),
      };
    });
  });

  protected readonly points = computed<string>(() =>
    this.coords()
      .map((p) => `${p.x},${p.y}`)
      .join(' ')
  );

  protected readonly lastPoint = computed<{ x: number; y: number } | null>(() => {
    const list = this.coords();
    return list.length > 0 ? list[list.length - 1] : null;
  });
}
