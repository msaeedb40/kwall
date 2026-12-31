import { ChangeDetectionStrategy, Component, computed, input } from '@angular/core';

export type SeverityLevel = 'trace' | 'info' | 'low' | 'medium' | 'high' | 'critical';

const SEVERITY_LABELS: Readonly<Record<SeverityLevel, { readonly icon: string; readonly text: string }>> = {
  trace: { icon: '·', text: 'Trace' },
  info: { icon: 'ℹ', text: 'Info' },
  low: { icon: '◦', text: 'Low' },
  medium: { icon: '▲', text: 'Medium' },
  high: { icon: '◆', text: 'High' },
  critical: { icon: '✖', text: 'Critical' },
};

/** Non-color-only severity badge (icon + text + semantic CSS class). */
@Component({
  selector: 'kwall-severity-badge',
  standalone: true,
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <span class="badge badge-{{ severity() }}" [attr.aria-label]="'Severity: ' + meta().text">
      <span aria-hidden="true">{{ meta().icon }}</span>
      <span>{{ meta().text }}</span>
    </span>
  `,
})
export class SeverityBadgeComponent {
  readonly severity = input.required<SeverityLevel>();

  protected readonly meta = computed<{ readonly icon: string; readonly text: string }>(
    () => SEVERITY_LABELS[this.severity()]
  );
}
