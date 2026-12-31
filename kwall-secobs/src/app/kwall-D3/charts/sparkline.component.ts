import { ChangeDetectionStrategy, Component, computed, input } from '@angular/core';
import { SEVERITY_COLORS } from '../scales/severity-scales';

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
      <polyline
        fill="none"
        [attr.stroke]="color()"
        stroke-width="2"
        [attr.points]="points()"
      />
    </svg>
  `,
})
export class SparklineComponent {
  readonly values = input.required<ReadonlyArray<number>>();
  readonly label = input<string>('Trend sparkline');
  readonly color = input<string>(SEVERITY_COLORS.info);

  protected readonly points = computed<string>(() => {
    const vals = this.values();
    if (vals.length === 0) {
      return '';
    }
    const maxVal = Math.max(...vals, 1);
    const step = vals.length > 1 ? 116 / (vals.length - 1) : 0;
    return vals
      .map((v, idx) => `${(2 + idx * step).toFixed(1)},${(30 - (v / maxVal) * 26).toFixed(1)}`)
      .join(' ');
  });
}
