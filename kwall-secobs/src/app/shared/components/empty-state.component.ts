import { ChangeDetectionStrategy, Component, input } from '@angular/core';

/** Reusable accessible empty-state placeholder shared across feature views. */
@Component({
  selector: 'kwall-empty-state',
  standalone: true,
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <div
      role="status"
      aria-live="polite"
      class="rounded-lg border border-dashed border-kwall-border bg-kwall-surface/60 p-8 text-center"
    >
      <p class="text-sm font-semibold text-kwall-text">{{ title() }}</p>
      <p class="mt-1 text-xs text-kwall-muted">{{ description() }}</p>
    </div>
  `,
})
export class EmptyStateComponent {
  readonly title = input<string>('No records found');
  readonly description = input<string>('Adjust your filters or time range to see more results.');
}
