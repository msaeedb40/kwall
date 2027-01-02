import {
  ChangeDetectionStrategy,
  Component,
  HostListener,
  OnInit,
  inject,
  signal,
  viewChild,
} from '@angular/core';
import { RouterLink, RouterLinkActive, RouterOutlet } from '@angular/router';
import { KwallApiService } from '../../core/api/kwall-api.service';
import { AuthStateService } from '../../core/auth/auth-state.service';
import { NAV_GROUPS } from '../../core/config/feature-modules.config';
import { SessionStorageService } from '../../core/storage/session-storage.service';
import { CommandPaletteComponent } from '../../shared/components/command-palette.component';
import { KwallRole } from '../../shared/models/api.models';

type ApiStatus = 'checking' | 'ready' | 'standby';

@Component({
  selector: 'kwall-shell',
  standalone: true,
  imports: [RouterOutlet, RouterLink, RouterLinkActive, CommandPaletteComponent],
  styleUrl: '../../app.css',
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <a class="skip-link" href="#main-content">Skip to main content</a>
    <div
      class="shell"
      [class.collapsed]="collapsed()"
      [class.mobile-open]="mobileMenuOpen()"
    >
      <header role="banner" class="shell-header">
        <button
          type="button"
          class="rounded-md border border-kwall-border px-2 py-1 text-xs font-medium text-kwall-text hover:border-kwall-accent"
          (click)="onNavToggle()"
          [attr.aria-expanded]="mobileMenuOpen() || !collapsed()"
          aria-controls="primary-nav"
          aria-label="Toggle navigation sidebar"
        >
          <span class="md:hidden">Menu</span>
          <span class="hidden md:inline">{{ collapsed() ? '»' : '«' }}</span>
        </button>

        <a
          routerLink="/overview"
          class="flex items-center gap-2 text-sm font-bold tracking-wide text-kwall-text no-underline"
        >
          <svg
            aria-hidden="true"
            viewBox="0 0 24 24"
            fill="none"
            class="h-5 w-5 text-kwall-accent"
          >
            <path
              d="M12 2.5 20 7v10l-8 4.5L4 17V7l8-4.5Z"
              stroke="currentColor"
              stroke-width="1.8"
              stroke-linejoin="round"
            />
            <path
              d="M12 7.5 16 10v4l-4 2.5L8 14v-4l4-2.5Z"
              fill="currentColor"
              fill-opacity="0.22"
              stroke="currentColor"
              stroke-width="1.2"
            />
          </svg>
          <span>k<span class="text-kwall-accent">WALL</span> <span class="hidden text-kwall-muted sm:inline">SecObs</span></span>
        </a>

        <button
          type="button"
          class="ml-2 hidden items-center gap-2 rounded-md border border-kwall-border bg-kwall-bg px-3 py-1 text-xs text-kwall-muted transition hover:border-kwall-accent hover:text-kwall-text sm:inline-flex"
          (click)="openPalette()"
          aria-label="Open command palette"
        >
          <span>Jump to module…</span>
          <kbd class="rounded border border-kwall-border-strong bg-kwall-surface px-1.5 py-0.5 text-[10px]">
            ⌘K
          </kbd>
        </button>

        <div class="ml-auto flex items-center gap-2.5">
          <span
            class="badge"
            [class.badge-low]="apiStatus() === 'ready'"
            [class.badge-trace]="apiStatus() === 'checking'"
            [class.badge-medium]="apiStatus() === 'standby'"
            role="status"
            aria-live="polite"
          >
            <span
              class="h-1.5 w-1.5 rounded-full"
              [class.bg-teal-400]="apiStatus() === 'ready'"
              [class.bg-slate-400]="apiStatus() === 'checking'"
              [class.bg-amber-400]="apiStatus() === 'standby'"
              aria-hidden="true"
            ></span>
            {{ apiStatus() === 'ready' ? 'API Ready' : apiStatus() === 'checking' ? 'Checking…' : 'Standby' }}
          </span>

          <div class="flex items-center gap-1.5">
            <label for="kwall-role-select" class="sr-only">Active RBAC role</label>
            <select
              id="kwall-role-select"
              class="kwall-select w-auto py-1 text-xs capitalize"
              [value]="activeRole()"
              (change)="onRoleChange($event)"
              aria-label="Active RBAC role"
            >
              @for (role of roles; track role) {
                <option [value]="role">{{ role }}</option>
              }
            </select>
          </div>
        </div>
      </header>

      <div
        class="drawer-backdrop"
        aria-hidden="true"
        (click)="closeMobileMenu()"
      ></div>

      <nav id="primary-nav" aria-label="Primary navigation" class="shell-nav">
        <div class="space-y-4">
          @for (group of navGroups; track group.label) {
            <div>
              @if (!collapsed() || mobileMenuOpen()) {
                <p class="mb-1 px-2.5 text-[10px] font-semibold uppercase tracking-wider text-kwall-muted">
                  {{ group.label }}
                </p>
              }
              <ul class="m-0 list-none space-y-0.5 p-0">
                @for (item of group.items; track item.path) {
                  <li>
                    <a
                      [routerLink]="['/' + item.path]"
                      routerLinkActive="border-l-kwall-accent bg-kwall-bg text-kwall-accent"
                      class="flex items-center gap-2.5 truncate rounded-r-md border-l-2 border-transparent px-2.5 py-1.5 text-xs font-medium text-kwall-text-secondary transition hover:bg-kwall-bg/60 hover:text-kwall-text"
                      [attr.aria-label]="item.title"
                      [attr.title]="collapsed() ? item.title : null"
                      (click)="closeMobileMenu()"
                    >
                      <span
                        class="inline-flex h-5 w-5 shrink-0 items-center justify-center rounded border border-kwall-border bg-kwall-bg/80 font-mono text-[9px] font-semibold text-kwall-muted"
                        aria-hidden="true"
                      >
                        {{ item.shortCode }}
                      </span>
                      @if (!collapsed() || mobileMenuOpen()) {
                        <span class="truncate">{{ item.title }}</span>
                      }
                    </a>
                  </li>
                }
              </ul>
            </div>
          }
        </div>
      </nav>

      <main id="main-content" role="main" tabindex="-1" class="shell-main">
        <router-outlet />
      </main>
    </div>

    <kwall-command-palette />
  `,
})
export class ShellComponent implements OnInit {
  private readonly sessionStorage = inject(SessionStorageService);
  private readonly auth = inject(AuthStateService);
  private readonly api = inject(KwallApiService);
  private readonly paletteRef = viewChild(CommandPaletteComponent);

  protected readonly navGroups = NAV_GROUPS;
  protected readonly roles: ReadonlyArray<KwallRole> = [
    'viewer',
    'analyst',
    'operator',
    'admin',
  ];
  protected readonly apiStatus = signal<ApiStatus>('checking');
  protected readonly activeRole = (): KwallRole => this.auth.role() ?? 'viewer';
  protected readonly collapsed = signal<boolean>(
    this.sessionStorage.get<boolean>('sidebar_collapsed') ?? false
  );
  protected readonly mobileMenuOpen = signal<boolean>(false);

  ngOnInit(): void {
    this.api.getHealth(2500).subscribe({
      next: (health) => {
        this.apiStatus.set(health.healthy ? 'ready' : 'standby');
      },
      error: () => {
        this.apiStatus.set('standby');
      },
    });
  }

  @HostListener('window:keydown.escape')
  onEscape(): void {
    if (this.mobileMenuOpen()) {
      this.mobileMenuOpen.set(false);
    }
  }

  protected openPalette(): void {
    this.paletteRef()?.open();
  }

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

  protected onNavToggle(): void {
    if (window.matchMedia('(max-width: 768px)').matches) {
      this.mobileMenuOpen.update((v) => !v);
      return;
    }
    const next = !this.collapsed();
    this.collapsed.set(next);
    this.sessionStorage.set<boolean>('sidebar_collapsed', next);
  }

  protected closeMobileMenu(): void {
    this.mobileMenuOpen.set(false);
  }
}
