import { ChangeDetectionStrategy, Component, inject, signal } from '@angular/core';
import { RouterLink, RouterLinkActive, RouterOutlet } from '@angular/router';
import { FEATURE_MODULES } from '../../core/config/feature-modules.config';
import { SessionStorageService } from '../../core/storage/session-storage.service';

@Component({
  selector: 'kwall-shell',
  standalone: true,
  imports: [RouterOutlet, RouterLink, RouterLinkActive],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <a class="skip-link" href="#main-content">Skip to main content</a>
    <div class="shell" [class.collapsed]="collapsed()">
      <header role="banner" class="shell-header">
        <button
          type="button"
          (click)="toggleSidebar()"
          [attr.aria-expanded]="!collapsed()"
          aria-controls="primary-nav"
          aria-label="Toggle navigation sidebar"
        >
          Menu
        </button>
        <span class="brand">kWALL SecObs</span>
      </header>
      <nav id="primary-nav" aria-label="Primary navigation" class="shell-nav">
        <ul>
          @for (item of modules; track item.path) {
            <li>
              <a
                [routerLink]="['/' + item.path]"
                routerLinkActive="active"
                [attr.aria-label]="item.title"
              >
                {{ item.title }}
              </a>
            </li>
          }
        </ul>
      </nav>
      <main id="main-content" role="main" tabindex="-1" class="shell-main">
        <router-outlet />
      </main>
    </div>
  `,
})
export class ShellComponent {
  private readonly sessionStorage = inject(SessionStorageService);
  protected readonly modules = FEATURE_MODULES;
  protected readonly collapsed = signal<boolean>(
    this.sessionStorage.get<boolean>('sidebar_collapsed') ?? false
  );

  protected toggleSidebar(): void {
    const next = !this.collapsed();
    this.collapsed.set(next);
    this.sessionStorage.set<boolean>('sidebar_collapsed', next);
  }
}
