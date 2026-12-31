import { ChangeDetectionStrategy, Component, input } from '@angular/core';
import { RouterLink } from '@angular/router';

/** Consistent unauthenticated/error layout styled with kWALL Tailwind v4 tokens. */
@Component({
  selector: 'kwall-error-layout',
  standalone: true,
  imports: [RouterLink],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <div class="flex min-h-screen items-center justify-center bg-kwall-bg p-6 text-kwall-text">
      <main
        role="main"
        aria-live="polite"
        class="kwall-panel w-full max-w-md space-y-4 text-center"
      >
        <p class="tabular-metrics text-sm font-semibold text-kwall-accent">{{ code() }}</p>
        <h1 class="text-2xl font-semibold tracking-tight">{{ title() }}</h1>
        <p class="text-sm text-kwall-muted">{{ message() }}</p>
        <div class="pt-2">
          <a routerLink="/overview" class="kwall-btn kwall-btn-primary">
            Return to Security Overview
          </a>
        </div>
      </main>
    </div>
  `,
})
export class ErrorLayoutComponent {
  readonly code = input<number>(403);
  readonly title = input<string>('Access Denied');
  readonly message = input<string>('Your role does not grant access to this resource.');
}
