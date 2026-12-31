import { ChangeDetectionStrategy, Component, input } from '@angular/core';
import { RouterOutlet } from '@angular/router';

/** Minimal unauthenticated layout using semantic landmarks and Tailwind v4 tokens. */
@Component({
  selector: 'kwall-auth-layout',
  standalone: true,
  imports: [RouterOutlet],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <div class="flex min-h-screen items-center justify-center bg-kwall-bg p-6 text-kwall-text">
      <main
        role="main"
        class="w-full max-w-md rounded-xl border border-kwall-border bg-kwall-surface p-8"
      >
        <h1 class="mb-2 text-xl font-semibold">{{ heading() }}</h1>
        <p class="mb-6 text-sm text-kwall-muted">{{ subtitle() }}</p>
        <router-outlet />
      </main>
    </div>
  `,
})
export class AuthLayoutComponent {
  readonly heading = input<string>('kWALL SecObs');
  readonly subtitle = input<string>('Sign in with your organization identity provider.');
}
