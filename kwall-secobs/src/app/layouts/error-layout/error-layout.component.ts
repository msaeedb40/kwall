import { ChangeDetectionStrategy, Component, input } from '@angular/core';
import { RouterLink } from '@angular/router';

@Component({
  selector: 'kwall-error-layout',
  standalone: true,
  imports: [RouterLink],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <main role="main" class="error-layout" aria-live="polite">
      <h1>{{ code() }} — {{ title() }}</h1>
      <p>{{ message() }}</p>
      <a routerLink="/overview">Return to Security Overview</a>
    </main>
  `,
})
export class ErrorLayoutComponent {
  readonly code = input<number>(403);
  readonly title = input<string>('Access Denied');
  readonly message = input<string>('Your role does not grant access to this resource.');
}
