import { ChangeDetectionStrategy, Component, inject, signal } from '@angular/core';
import { RouterLink, RouterLinkActive, RouterOutlet } from '@angular/router';
import { AuthStateService } from '../../core/auth/auth-state.service';
import { FEATURE_MODULES } from '../../core/config/feature-modules.config';
import { SessionStorageService } from '../../core/storage/session-storage.service';
import { KwallRole } from '../../shared/models/api.models';

@Component({
  selector: 'kwall-shell',
  standalone: true,
  imports: [RouterOutlet, RouterLink, RouterLinkActive],
  styleUrl: '../../app.css',
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <a class="skip-link" href="#main-content">Skip to main content</a>
    <div class="shell" [class.collapsed]="collapsed()">
      <header role="banner" class="shell-header">
        <button
          type="button"
          class="rounded border border-kwall-border px-2.5 py-1 text-xs font-medium text-kwall-text hover:border-kwall-accent"
          (click)="toggleSidebar()"
          [attr.aria-expanded]="!collapsed()"
          aria-controls="primary-nav"
          aria-label="Toggle navigation sidebar"
        >
          {{ collapsed() ? 'Expand' : 'Menu' }}
        </button>
        <span class="text-sm font-bold tracking-wide text-kwall-text">
          k<span class="text-kwall-accent">WALL</span> SecObs
        </span>
        <div class="ml-auto flex items-center gap-2">
          <label for="kwall-role-select" class="text-[11px] text-kwall-muted">Role</label>
          <select
            id="kwall-role-select"
            class="kwall-select w-auto py-1 text-xs"
            [value]="activeRole()"
            (change)="onRoleChange($event)"
            aria-label="Active RBAC role"
          >
            @for (role of roles; track role) {
              <option [value]="role">{{ role }}</option>
            }
          </select>
          <span class="hidden rounded-full border border-kwall-border px-2.5 py-0.5 text-[11px] text-kwall-muted sm:inline">
            eBPF Security &amp; Observability
          </span>
        </div>
      </header>
      <nav id="primary-nav" aria-label="Primary navigation" class="shell-nav">
        <ul class="space-y-1 list-none p-0 m-0">
          @for (item of modules; track item.path) {
            <li>
              <a
                [routerLink]="['/' + item.path]"
                routerLinkActive="bg-kwall-bg text-kwall-accent border-kwall-accent"
                class="block truncate rounded-md border border-transparent px-3 py-2 text-xs font-medium text-kwall-muted transition hover:bg-kwall-bg/60 hover:text-kwall-text"
                [attr.aria-label]="item.title"
                [attr.title]="collapsed() ? item.title : null"
              >
                {{ collapsed() ? item.title.slice(0, 2).toUpperCase() : item.title }}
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
  private readonly auth = inject(AuthStateService);
  protected readonly modules = FEATURE_MODULES;
  protected readonly roles: ReadonlyArray<KwallRole> = [
    'viewer',
    'analyst',
    'operator',
    'admin',
  ];
  protected readonly activeRole = (): KwallRole => this.auth.role() ?? 'viewer';
  protected readonly collapsed = signal<boolean>(
    this.sessionStorage.get<boolean>('sidebar_collapsed') ?? false
  );

  protected onRoleChange(event: Event): void {
    const target = event.target;
    if (!(target instanceof HTMLSelectElement)) {
      return;
    }
    const value = target.value;
    if (
      value === 'viewer' ||
      value === 'analyst' ||
      value === 'operator' ||
      value === 'admin'
    ) {
      this.auth.setUser({
        subject: `local-${value}`,
        displayName: `Local ${value}`,
        role: value,
      });
    }
  }

  protected toggleSidebar(): void {
    const next = !this.collapsed();
    this.collapsed.set(next);
    this.sessionStorage.set<boolean>('sidebar_collapsed', next);
  }
}
