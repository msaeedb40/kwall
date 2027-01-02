import {
  ChangeDetectionStrategy,
  Component,
  ElementRef,
  HostListener,
  computed,
  inject,
  signal,
  viewChild,
} from '@angular/core';
import { Router } from '@angular/router';
import { FEATURE_MODULES, FeatureModuleMeta } from '../../core/config/feature-modules.config';

/**
 * Keyboard-accessible Command Palette (⌘K / Ctrl+K) built on native `<dialog>`.
 * Filters all kWALL modules by title, pillar group, endpoint, and keywords.
 */
@Component({
  selector: 'kwall-command-palette',
  standalone: true,
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <dialog
      #dialogEl
      aria-label="Quick navigation command palette"
      class="m-auto mt-[12vh] w-[min(34rem,92vw)] rounded-xl border border-kwall-border-strong bg-kwall-surface p-0 text-kwall-text shadow-2xl backdrop:bg-slate-950/70 backdrop:backdrop-blur-xs"
      (click)="onBackdropClick($event)"
      (close)="onNativeClose()"
    >
      <div class="flex items-center gap-2 border-b border-kwall-border px-4 py-3">
        <svg
          aria-hidden="true"
          viewBox="0 0 20 20"
          fill="none"
          stroke="currentColor"
          stroke-width="1.7"
          class="h-4 w-4 shrink-0 text-kwall-muted"
        >
          <circle cx="9" cy="9" r="6" />
          <path d="m14 14 4 4" stroke-linecap="round" />
        </svg>
        <input
          #searchInput
          type="search"
          class="w-full bg-transparent text-sm text-kwall-text placeholder:text-kwall-muted focus:outline-none"
          placeholder="Jump to module, endpoint, or capability…"
          aria-label="Search modules"
          [value]="query()"
          (input)="onQueryInput($event)"
          (keydown)="onKeyDown($event)"
        />
        <kbd class="rounded border border-kwall-border-strong bg-kwall-bg px-1.5 py-0.5 text-[10px] text-kwall-muted">
          ESC
        </kbd>
      </div>

      <div class="max-h-80 overflow-y-auto p-2" role="listbox" aria-label="Matching modules">
        @if (matches().length === 0) {
          <p class="px-3 py-8 text-center text-xs text-kwall-muted">
            No modules match "{{ query() }}".
          </p>
        } @else {
          @for (item of matches(); track item.path; let idx = $index) {
            <button
              type="button"
              role="option"
              [attr.aria-selected]="idx === activeIndex()"
              class="flex w-full items-center justify-between gap-3 rounded-lg px-3 py-2 text-left transition"
              [class.bg-kwall-surface-elevated]="idx === activeIndex()"
              [class.text-kwall-accent]="idx === activeIndex()"
              [class.text-kwall-text]="idx !== activeIndex()"
              (mouseenter)="activeIndex.set(idx)"
              (click)="selectModule(item)"
            >
              <div class="min-w-0">
                <p class="truncate text-xs font-semibold">{{ item.title }}</p>
                <p class="truncate font-mono text-[10px] text-kwall-muted">{{ item.endpoint }}</p>
              </div>
              <span class="shrink-0 rounded border border-kwall-border px-2 py-0.5 text-[10px] text-kwall-muted">
                {{ item.group }}
              </span>
            </button>
          }
        }
      </div>

      <div class="flex items-center justify-between border-t border-kwall-border px-4 py-2 text-[10px] text-kwall-muted">
        <span>↑↓ navigate · Enter open</span>
        <span class="tabular-metrics">{{ matches().length }} modules</span>
      </div>
    </dialog>
  `,
})
export class CommandPaletteComponent {
  private readonly router = inject(Router);
  private readonly dialogRef = viewChild<ElementRef<HTMLDialogElement>>('dialogEl');
  private readonly searchRef = viewChild<ElementRef<HTMLInputElement>>('searchInput');

  protected readonly query = signal<string>('');
  protected readonly activeIndex = signal<number>(0);

  protected readonly matches = computed<ReadonlyArray<FeatureModuleMeta>>(() => {
    const q = this.query().trim().toLowerCase();
    if (!q) {
      return FEATURE_MODULES;
    }
    return FEATURE_MODULES.filter((item) => {
      return (
        item.title.toLowerCase().includes(q) ||
        item.group.toLowerCase().includes(q) ||
        item.endpoint.toLowerCase().includes(q) ||
        item.path.toLowerCase().includes(q) ||
        item.keywords.some((kw) => kw.toLowerCase().includes(q))
      );
    });
  });

  @HostListener('window:keydown', ['$event'])
  onGlobalShortcut(event: KeyboardEvent): void {
    if ((event.metaKey || event.ctrlKey) && event.key.toLowerCase() === 'k') {
      event.preventDefault();
      this.open();
    }
  }

  open(): void {
    const dialog = this.dialogRef()?.nativeElement;
    if (!dialog) {
      return;
    }
    this.query.set('');
    this.activeIndex.set(0);
    if (!dialog.open) {
      dialog.showModal();
    }
    setTimeout(() => {
      this.searchRef()?.nativeElement.focus();
    }, 0);
  }

  close(): void {
    const dialog = this.dialogRef()?.nativeElement;
    if (dialog?.open) {
      dialog.close();
    }
  }

  protected onNativeClose(): void {
    this.query.set('');
    this.activeIndex.set(0);
  }

  protected onBackdropClick(event: MouseEvent): void {
    const dialog = this.dialogRef()?.nativeElement;
    if (dialog && event.target === dialog) {
      this.close();
    }
  }

  protected onQueryInput(event: Event): void {
    const target = event.target;
    if (target instanceof HTMLInputElement) {
      this.query.set(target.value);
      this.activeIndex.set(0);
    }
  }

  protected onKeyDown(event: KeyboardEvent): void {
    const list = this.matches();
    if (event.key === 'ArrowDown') {
      event.preventDefault();
      if (list.length > 0) {
        this.activeIndex.set((this.activeIndex() + 1) % list.length);
      }
    } else if (event.key === 'ArrowUp') {
      event.preventDefault();
      if (list.length > 0) {
        this.activeIndex.set((this.activeIndex() - 1 + list.length) % list.length);
      }
    } else if (event.key === 'Enter') {
      event.preventDefault();
      const chosen = list[this.activeIndex()];
      if (chosen) {
        this.selectModule(chosen);
      }
    }
  }

  protected selectModule(item: FeatureModuleMeta): void {
    this.close();
    void this.router.navigate(['/' + item.path]);
  }
}
