import { ChangeDetectionStrategy, Component, effect, inject, input, signal } from '@angular/core';
import { KwallApiService } from '../../core/api/kwall-api.service';
import { ModuleResponse, RestModulePath } from '../models/api.models';

/**
 * Reusable single-responsibility view for API-backed feature pages.
 * Eliminates duplicating loading/error/subscription logic across all 17 modules.
 */
@Component({
  selector: 'kwall-module-view',
  standalone: true,
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <section [attr.aria-labelledby]="headingId()">
      <h1 [id]="headingId()">{{ title() }}</h1>
      @if (error(); as err) {
        <p role="alert">{{ err }}</p>
      } @else if (state(); as data) {
        <p>Module: {{ data.module }} — Status: {{ data.status }} (v{{ data.api_version }})</p>
      } @else {
        <p aria-live="polite">Loading {{ title() }}…</p>
      }
    </section>
  `,
})
export class ModuleViewComponent {
  private readonly api = inject(KwallApiService);

  readonly headingId = input.required<string>();
  readonly title = input.required<string>();
  readonly endpoint = input.required<RestModulePath>();

  protected readonly state = signal<ModuleResponse | null>(null);
  protected readonly error = signal<string | null>(null);

  constructor() {
    effect((onCleanup) => {
      const target = this.endpoint();
      const label = this.title();
      this.state.set(null);
      this.error.set(null);
      const sub = this.api.getModule(target).subscribe({
        next: (res) => this.state.set(res),
        error: () => this.error.set(`Unable to load ${label} data.`),
      });
      onCleanup(() => sub.unsubscribe());
    });
  }
}
