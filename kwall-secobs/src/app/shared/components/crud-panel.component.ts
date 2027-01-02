import { HttpErrorResponse } from '@angular/common/http';
import {
  ChangeDetectionStrategy,
  Component,
  computed,
  effect,
  inject,
  input,
  signal,
} from '@angular/core';
import { Observable, forkJoin } from 'rxjs';
import { KwallApiService } from '../../core/api/kwall-api.service';
import { ResourceItem, RestModulePath } from '../models/api.models';
import { EmptyStateComponent } from './empty-state.component';

type StatusFilter = 'all' | 'enabled' | 'disabled';

/**
 * Reusable RBAC-gated CRUD panel wired to `/api/v1/{module}/items`.
 * Supports Create, List/Refresh, Search & Status Filter, Multi-select Bulk
 * Enable/Disable/Delete, View/Inspect (`getById`), inline Edit/Save,
 * Duplicate, Enable/Disable toggle, Delete (inline confirmation), and Export JSON.
 */
@Component({
  selector: 'kwall-crud-panel',
  standalone: true,
  imports: [EmptyStateComponent],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <section
      [attr.aria-label]="itemLabel() + ' management'"
      class="kwall-card space-y-4"
    >
      <div class="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h2 class="text-sm font-semibold text-kwall-text">
            Manage {{ itemLabel() }}s
          </h2>
          <p class="text-[11px] text-kwall-muted">
            <span class="tabular-metrics">{{ filteredItems().length }}</span> shown
            @if (selectedCount() > 0) {
              · <span class="tabular-metrics text-kwall-accent">{{ selectedCount() }} selected</span>
            }
          </p>
        </div>
        <div class="flex flex-wrap items-center gap-2">
          <label class="kwall-btn cursor-pointer">
            Import JSON
            <input
              type="file"
              accept="application/json,.json"
              class="sr-only"
              (change)="importJson($event)"
            />
          </label>
          <button
            type="button"
            class="kwall-btn"
            [disabled]="items().length === 0"
            (click)="exportJson()"
          >
            Export JSON
          </button>
          <button
            type="button"
            class="kwall-btn"
            [disabled]="loading()"
            (click)="reload()"
          >
            {{ loading() ? 'Loading…' : 'Refresh' }}
          </button>
        </div>
      </div>

      <div class="grid grid-cols-1 gap-3 md:grid-cols-3">
        <form
          class="flex flex-wrap items-end gap-3 md:col-span-2"
          (submit)="createItem($event, newNameInput.value); newNameInput.value = ''"
        >
          <div class="min-w-52 flex-1">
            <label [attr.for]="inputId()" class="kwall-label">
              New {{ itemLabel() }} Name
            </label>
            <input
              #newNameInput
              [id]="inputId()"
              type="text"
              class="kwall-input"
              [placeholder]="'e.g. default-' + itemLabel().toLowerCase().replaceAll(' ', '-')"
              required
            />
          </div>
          <button type="submit" class="kwall-btn kwall-btn-primary" [disabled]="busy()">
            Create {{ itemLabel() }}
          </button>
        </form>

        <div>
          <label [attr.for]="filterId()" class="kwall-label">Filter</label>
          <div class="flex gap-1.5">
            <input
              [id]="filterId()"
              type="search"
              class="kwall-input"
              placeholder="Search by ID or name…"
              [value]="filterQuery()"
              (input)="onFilterInput($event)"
            />
            @if (filterQuery().length > 0 || statusFilter() !== 'all') {
              <button type="button" class="kwall-btn" (click)="clearFilters()">
                Clear
              </button>
            }
          </div>
        </div>
      </div>

      <div class="flex flex-wrap items-center justify-between gap-2">
        <div class="flex flex-wrap items-center gap-2">
          <div class="flex flex-wrap items-center gap-1.5" role="group" aria-label="Status filter">
            @for (tab of statusTabs; track tab) {
              <button
                type="button"
                class="kwall-btn capitalize"
                [class.kwall-btn-primary]="statusFilter() === tab"
                [attr.aria-pressed]="statusFilter() === tab"
                (click)="statusFilter.set(tab)"
              >
                {{ tab }}
              </button>
            }
          </div>
          <label [attr.for]="sortId()" class="sr-only">Sort items</label>
          <select
            [id]="sortId()"
            class="kwall-select w-auto py-1 text-xs"
            [value]="sortMode()"
            (change)="onSortChange($event)"
            aria-label="Sort items"
          >
            <option value="default">Sort: Default</option>
            <option value="name-asc">Name A → Z</option>
            <option value="name-desc">Name Z → A</option>
            <option value="version-desc">Version (Newest)</option>
          </select>
        </div>

        @if (selectedCount() > 0) {
          <div class="flex flex-wrap items-center gap-1.5" role="group" aria-label="Bulk actions">
            @if (confirmBulkDelete()) {
              <span class="text-[11px] text-kwall-muted">
                Delete {{ selectedCount() }} selected?
              </span>
              <button
                type="button"
                class="kwall-btn kwall-btn-danger"
                [disabled]="busy()"
                (click)="bulkDelete()"
              >
                Confirm Delete
              </button>
              <button
                type="button"
                class="kwall-btn"
                (click)="confirmBulkDelete.set(false)"
              >
                Cancel
              </button>
            } @else {
              <button
                type="button"
                class="kwall-btn"
                [disabled]="busy()"
                (click)="bulkSetEnabled(true)"
              >
                Enable Selected
              </button>
              <button
                type="button"
                class="kwall-btn"
                [disabled]="busy()"
                (click)="bulkSetEnabled(false)"
              >
                Disable Selected
              </button>
              <button
                type="button"
                class="kwall-btn kwall-btn-danger"
                [disabled]="busy()"
                (click)="confirmBulkDelete.set(true)"
              >
                Delete Selected
              </button>
              <button
                type="button"
                class="kwall-btn"
                (click)="clearSelection()"
              >
                Clear Selection
              </button>
            }
          </div>
        }
      </div>

      @if (feedback(); as msg) {
        <p role="status" aria-live="polite" class="text-xs text-kwall-muted">{{ msg }}</p>
      }

      @if (inspected(); as detail) {
        <div class="rounded-lg border border-kwall-border-strong bg-kwall-bg/60 p-3 text-xs">
          <div class="mb-2 flex items-center justify-between gap-2">
            <span class="font-semibold text-kwall-text">
              Inspecting <code class="kwall-code">{{ detail.id }}</code>
            </span>
            <button type="button" class="kwall-btn" (click)="inspected.set(null)">
              Close
            </button>
          </div>
          <dl class="grid grid-cols-2 gap-2 sm:grid-cols-4">
            <div>
              <dt class="text-[11px] text-kwall-muted">Module</dt>
              <dd class="font-mono">{{ detail.module }}</dd>
            </div>
            <div>
              <dt class="text-[11px] text-kwall-muted">Name</dt>
              <dd>{{ detail.name }}</dd>
            </div>
            <div>
              <dt class="text-[11px] text-kwall-muted">Enabled</dt>
              <dd>{{ detail.enabled ? 'true' : 'false' }}</dd>
            </div>
            <div>
              <dt class="text-[11px] text-kwall-muted">Version</dt>
              <dd class="tabular-metrics">v{{ detail.version }}</dd>
            </div>
          </dl>
        </div>
      }

      @if (filteredItems().length === 0) {
        <kwall-empty-state
          [title]="'No ' + itemLabel().toLowerCase() + 's found'"
          description="Create one above or adjust your filter to view items."
        />
      } @else {
        <div class="overflow-x-auto rounded-lg border border-kwall-border bg-kwall-bg/40">
          <table class="w-full text-left text-xs text-kwall-text">
            <thead>
              <tr class="border-b border-kwall-border text-kwall-muted">
                <th scope="col" class="w-9 px-3 py-2">
                  <input
                    type="checkbox"
                    [checked]="allFilteredSelected()"
                    (change)="toggleSelectAll()"
                    aria-label="Select all visible items"
                  />
                </th>
                <th scope="col" class="px-3 py-2 font-medium">ID</th>
                <th scope="col" class="px-3 py-2 font-medium">Name</th>
                <th scope="col" class="px-3 py-2 font-medium">Status</th>
                <th scope="col" class="px-3 py-2 font-medium">Version</th>
                <th scope="col" class="px-3 py-2 text-right font-medium">Actions</th>
              </tr>
            </thead>
            <tbody>
              @for (item of filteredItems(); track item.id) {
                <tr class="border-b border-kwall-border/50 hover:bg-kwall-bg/60">
                  <td class="px-3 py-2">
                    <input
                      type="checkbox"
                      [checked]="isSelected(item.id)"
                      (change)="toggleSelect(item.id)"
                      [attr.aria-label]="'Select ' + item.id"
                    />
                  </td>
                  <td class="px-3 py-2 font-mono text-[11px] text-kwall-muted">{{ item.id }}</td>
                  <td class="px-3 py-2">
                    @if (editingId() === item.id) {
                      <input
                        type="text"
                        class="kwall-input py-1"
                        [value]="editDraft()"
                        [attr.aria-label]="'Edit name for ' + item.id"
                        (input)="onEditInput($event)"
                        (keydown.enter)="saveEdit(item, editDraft())"
                        (keydown.escape)="cancelEdit()"
                      />
                    } @else {
                      {{ item.name }}
                    }
                  </td>
                  <td class="px-3 py-2">
                    <span
                      class="badge"
                      [class.badge-low]="item.enabled"
                      [class.badge-trace]="!item.enabled"
                    >
                      {{ item.enabled ? 'Enabled' : 'Disabled' }}
                    </span>
                  </td>
                  <td class="tabular-metrics px-3 py-2">v{{ item.version }}</td>
                  <td class="px-3 py-2">
                    <div class="flex flex-wrap justify-end gap-1.5">
                      @if (editingId() === item.id) {
                        <button
                          type="button"
                          class="kwall-btn kwall-btn-primary"
                          [disabled]="busy()"
                          (click)="saveEdit(item, editDraft())"
                        >
                          Save
                        </button>
                        <button type="button" class="kwall-btn" (click)="cancelEdit()">
                          Cancel
                        </button>
                      } @else if (confirmDeleteId() === item.id) {
                        <span class="self-center text-[11px] text-kwall-muted">Delete?</span>
                        <button
                          type="button"
                          class="kwall-btn kwall-btn-danger"
                          [disabled]="busy()"
                          (click)="confirmDelete(item)"
                        >
                          Confirm
                        </button>
                        <button
                          type="button"
                          class="kwall-btn"
                          (click)="confirmDeleteId.set(null)"
                        >
                          Cancel
                        </button>
                      } @else {
                        <button
                          type="button"
                          class="kwall-btn"
                          [disabled]="busy()"
                          (click)="inspectItem(item)"
                        >
                          View
                        </button>
                        <button
                          type="button"
                          class="kwall-btn"
                          [disabled]="busy()"
                          (click)="startEdit(item)"
                        >
                          Edit
                        </button>
                        <button
                          type="button"
                          class="kwall-btn"
                          [disabled]="busy()"
                          (click)="duplicateItem(item)"
                        >
                          Duplicate
                        </button>
                        <button
                          type="button"
                          class="kwall-btn"
                          [disabled]="busy()"
                          (click)="toggleEnabled(item)"
                        >
                          {{ item.enabled ? 'Disable' : 'Enable' }}
                        </button>
                        <button
                          type="button"
                          class="kwall-btn kwall-btn-danger"
                          [disabled]="busy()"
                          (click)="requestDelete(item)"
                        >
                          Delete
                        </button>
                      }
                    </div>
                  </td>
                </tr>
              }
            </tbody>
          </table>
        </div>
      }
    </section>
  `,
})
export class CrudPanelComponent {
  private readonly api = inject(KwallApiService);

  readonly endpoint = input.required<RestModulePath>();
  readonly itemLabel = input<string>('Item');

  protected readonly statusTabs: ReadonlyArray<StatusFilter> = ['all', 'enabled', 'disabled'];

  protected readonly items = signal<ReadonlyArray<ResourceItem>>([]);
  protected readonly filterQuery = signal<string>('');
  protected readonly statusFilter = signal<StatusFilter>('all');
  protected readonly sortMode = signal<'default' | 'name-asc' | 'name-desc' | 'version-desc'>('default');
  protected readonly selectedIds = signal<ReadonlySet<string>>(new Set());
  protected readonly loading = signal<boolean>(false);
  protected readonly busy = signal<boolean>(false);
  protected readonly feedback = signal<string | null>(null);
  protected readonly editingId = signal<string | null>(null);
  protected readonly editDraft = signal<string>('');
  protected readonly confirmDeleteId = signal<string | null>(null);
  protected readonly confirmBulkDelete = signal<boolean>(false);
  protected readonly inspected = signal<ResourceItem | null>(null);

  protected readonly filteredItems = computed<ReadonlyArray<ResourceItem>>(() => {
    const q = this.filterQuery().trim().toLowerCase();
    const status = this.statusFilter();
    const mode = this.sortMode();
    const filtered = this.items().filter((item) => {
      if (status === 'enabled' && !item.enabled) {
        return false;
      }
      if (status === 'disabled' && item.enabled) {
        return false;
      }
      if (!q) {
        return true;
      }
      return item.id.toLowerCase().includes(q) || item.name.toLowerCase().includes(q);
    });
    if (mode === 'name-asc') {
      return [...filtered].sort((a, b) =>
        a.name.localeCompare(b.name, undefined, { numeric: true, sensitivity: 'base' })
      );
    }
    if (mode === 'name-desc') {
      return [...filtered].sort((a, b) =>
        b.name.localeCompare(a.name, undefined, { numeric: true, sensitivity: 'base' })
      );
    }
    if (mode === 'version-desc') {
      return [...filtered].sort((a, b) => b.version - a.version);
    }
    return filtered;
  });

  protected readonly selectedCount = computed<number>(() => this.selectedIds().size);

  protected readonly allFilteredSelected = computed<boolean>(() => {
    const list = this.filteredItems();
    const sel = this.selectedIds();
    return list.length > 0 && list.every((item) => sel.has(item.id));
  });

  protected inputId(): string {
    return `crud-new-${this.endpoint().replaceAll('/', '-')}`;
  }

  protected filterId(): string {
    return `crud-filter-${this.endpoint().replaceAll('/', '-')}`;
  }

  protected sortId(): string {
    return `crud-sort-${this.endpoint().replaceAll('/', '-')}`;
  }

  protected isSelected(id: string): boolean {
    return this.selectedIds().has(id);
  }

  constructor() {
    effect(() => {
      this.endpoint();
      this.editingId.set(null);
      this.confirmDeleteId.set(null);
      this.confirmBulkDelete.set(false);
      this.selectedIds.set(new Set());
      this.inspected.set(null);
      this.filterQuery.set('');
      this.statusFilter.set('all');
      this.feedback.set(null);
      this.reload();
    });
  }

  protected onFilterInput(event: Event): void {
    const target = event.target;
    if (target instanceof HTMLInputElement) {
      this.filterQuery.set(target.value);
    }
  }

  protected clearFilters(): void {
    this.filterQuery.set('');
    this.statusFilter.set('all');
    this.sortMode.set('default');
  }

  protected onSortChange(event: Event): void {
    const target = event.target;
    if (!(target instanceof HTMLSelectElement)) {
      return;
    }
    const v = target.value;
    if (v === 'default' || v === 'name-asc' || v === 'name-desc' || v === 'version-desc') {
      this.sortMode.set(v);
    }
  }

  protected onEditInput(event: Event): void {
    const target = event.target;
    if (target instanceof HTMLInputElement) {
      this.editDraft.set(target.value);
    }
  }

  protected toggleSelect(id: string): void {
    const next = new Set(this.selectedIds());
    if (next.has(id)) {
      next.delete(id);
    } else {
      next.add(id);
    }
    this.selectedIds.set(next);
    this.confirmBulkDelete.set(false);
  }

  protected toggleSelectAll(): void {
    const list = this.filteredItems();
    const next = new Set(this.selectedIds());
    if (this.allFilteredSelected()) {
      for (const item of list) {
        next.delete(item.id);
      }
    } else {
      for (const item of list) {
        next.add(item.id);
      }
    }
    this.selectedIds.set(next);
    this.confirmBulkDelete.set(false);
  }

  protected clearSelection(): void {
    this.selectedIds.set(new Set());
    this.confirmBulkDelete.set(false);
  }

  protected reload(): void {
    const target = this.endpoint();
    this.loading.set(true);
    this.api.list(target).subscribe({
      next: (list) => {
        this.items.set(list);
        const validIds = new Set(list.map((i) => i.id));
        const pruned = new Set([...this.selectedIds()].filter((id) => validIds.has(id)));
        this.selectedIds.set(pruned);
        this.loading.set(false);
      },
      error: (err: unknown) => {
        this.loading.set(false);
        this.feedback.set(this.formatError('list', err));
      },
    });
  }

  protected inspectItem(item: ResourceItem): void {
    this.busy.set(true);
    this.api.getById(this.endpoint(), item.id).subscribe({
      next: (detail) => {
        this.busy.set(false);
        this.inspected.set(detail);
      },
      error: (err: unknown) => {
        this.busy.set(false);
        this.feedback.set(this.formatError('inspect', err));
      },
    });
  }

  protected createItem(event: Event, rawName: string): void {
    event.preventDefault();
    const name = rawName.trim();
    if (!name) {
      return;
    }
    this.busy.set(true);
    this.api.create(this.endpoint(), { name, enabled: true }).subscribe({
      next: (created) => {
        this.busy.set(false);
        this.feedback.set(`Created "${created.name}" (${created.id}).`);
        this.reload();
      },
      error: (err: unknown) => {
        this.busy.set(false);
        this.feedback.set(this.formatError('create', err));
      },
    });
  }

  protected duplicateItem(item: ResourceItem): void {
    this.busy.set(true);
    this.api
      .create(this.endpoint(), { name: `${item.name}-copy`, enabled: item.enabled })
      .subscribe({
        next: (created) => {
          this.busy.set(false);
          this.feedback.set(`Duplicated "${item.name}" as "${created.name}" (${created.id}).`);
          this.reload();
        },
        error: (err: unknown) => {
          this.busy.set(false);
          this.feedback.set(this.formatError('duplicate', err));
        },
      });
  }

  protected startEdit(item: ResourceItem): void {
    this.confirmDeleteId.set(null);
    this.editingId.set(item.id);
    this.editDraft.set(item.name);
  }

  protected cancelEdit(): void {
    this.editingId.set(null);
    this.editDraft.set('');
  }

  protected saveEdit(item: ResourceItem, rawName: string): void {
    const name = rawName.trim();
    if (!name) {
      this.feedback.set('Name must not be empty.');
      return;
    }
    this.busy.set(true);
    this.api.update(this.endpoint(), item.id, { name }).subscribe({
      next: (updated) => {
        this.busy.set(false);
        this.editingId.set(null);
        if (this.inspected()?.id === updated.id) {
          this.inspected.set(updated);
        }
        this.feedback.set(`Updated "${updated.name}" to v${updated.version}.`);
        this.reload();
      },
      error: (err: unknown) => {
        this.busy.set(false);
        this.feedback.set(this.formatError('update', err));
      },
    });
  }

  protected toggleEnabled(item: ResourceItem): void {
    const nextEnabled = !item.enabled;
    this.busy.set(true);
    this.api.update(this.endpoint(), item.id, { enabled: nextEnabled }).subscribe({
      next: (updated) => {
        this.busy.set(false);
        if (this.inspected()?.id === updated.id) {
          this.inspected.set(updated);
        }
        this.feedback.set(
          `${updated.enabled ? 'Enabled' : 'Disabled'} "${updated.name}" (v${updated.version}).`
        );
        this.reload();
      },
      error: (err: unknown) => {
        this.busy.set(false);
        this.feedback.set(this.formatError('update', err));
      },
    });
  }

  protected bulkSetEnabled(enabled: boolean): void {
    const ids = [...this.selectedIds()];
    if (ids.length === 0) {
      return;
    }
    const reqs: Array<Observable<ResourceItem>> = ids.map((id) =>
      this.api.update(this.endpoint(), id, { enabled })
    );
    this.busy.set(true);
    forkJoin(reqs).subscribe({
      next: (updated) => {
        this.busy.set(false);
        this.feedback.set(
          `${enabled ? 'Enabled' : 'Disabled'} ${updated.length} selected item(s).`
        );
        this.clearSelection();
        this.reload();
      },
      error: (err: unknown) => {
        this.busy.set(false);
        this.feedback.set(this.formatError('bulk update', err));
      },
    });
  }

  protected bulkDelete(): void {
    const ids = [...this.selectedIds()];
    if (ids.length === 0) {
      return;
    }
    const reqs: Array<Observable<void>> = ids.map((id) =>
      this.api.delete(this.endpoint(), id)
    );
    this.busy.set(true);
    forkJoin(reqs).subscribe({
      next: () => {
        this.busy.set(false);
        if (this.inspected() && ids.includes(this.inspected()?.id ?? '')) {
          this.inspected.set(null);
        }
        this.feedback.set(`Deleted ${ids.length} selected item(s).`);
        this.clearSelection();
        this.reload();
      },
      error: (err: unknown) => {
        this.busy.set(false);
        this.confirmBulkDelete.set(false);
        this.feedback.set(this.formatError('bulk delete', err));
      },
    });
  }

  protected requestDelete(item: ResourceItem): void {
    this.editingId.set(null);
    this.confirmDeleteId.set(item.id);
  }

  protected confirmDelete(item: ResourceItem): void {
    this.busy.set(true);
    this.api.delete(this.endpoint(), item.id).subscribe({
      next: () => {
        this.busy.set(false);
        this.confirmDeleteId.set(null);
        if (this.inspected()?.id === item.id) {
          this.inspected.set(null);
        }
        this.feedback.set(`Deleted "${item.name}" (${item.id}).`);
        this.reload();
      },
      error: (err: unknown) => {
        this.busy.set(false);
        this.confirmDeleteId.set(null);
        this.feedback.set(this.formatError('delete', err));
      },
    });
  }

  protected exportJson(): void {
    const json = JSON.stringify(
      this.filteredItems().map(({ name, enabled }) => ({ name, enabled })),
      null,
      2
    );
    const blob = new Blob([json], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `${this.itemLabel().toLowerCase().replaceAll(' ', '-')}.json`;
    link.click();
    URL.revokeObjectURL(url);
    this.feedback.set(`Exported ${this.filteredItems().length} item(s) as JSON.`);
  }

  protected importJson(event: Event): void {
    const input = event.target;
    if (!(input instanceof HTMLInputElement) || !input.files || input.files.length === 0) {
      return;
    }
    const file = input.files[0];
    input.value = '';
    file
      .text()
      .then((raw) => {
        const parsed: unknown = JSON.parse(raw);
        if (!Array.isArray(parsed)) {
          this.feedback.set('Invalid JSON format: expected an array of items.');
          return;
        }
        const entries: Array<{ readonly name: string; readonly enabled: boolean }> = [];
        for (const item of parsed) {
          if (
            typeof item === 'object' &&
            item !== null &&
            'name' in item &&
            typeof item.name === 'string' &&
            item.name.trim().length > 0
          ) {
            const enabled =
              'enabled' in item && typeof item.enabled === 'boolean' ? item.enabled : true;
            entries.push({ name: item.name.trim(), enabled });
          }
        }
        if (entries.length === 0) {
          this.feedback.set('No valid items found in uploaded JSON.');
          return;
        }
        const reqs = entries.map((entry) => this.api.create(this.endpoint(), entry));
        this.busy.set(true);
        forkJoin(reqs).subscribe({
          next: (created) => {
            this.busy.set(false);
            this.feedback.set(`Imported ${created.length} item(s).`);
            this.reload();
          },
          error: (err: unknown) => {
            this.busy.set(false);
            this.feedback.set(this.formatError('import', err));
          },
        });
      })
      .catch(() => {
        this.feedback.set('Could not read JSON file.');
      });
  }

  private formatError(action: string, err: unknown): string {
    if (err instanceof HttpErrorResponse) {
      if (err.status === 403) {
        return `Permission denied: your current role cannot ${action} items.`;
      }
      if (err.status === 404) {
        return `Item not found — it may have already been removed.`;
      }
      if (err.status === 422) {
        return `Invalid input — please check the fields and try again.`;
      }
      if (err.status === 0) {
        return `Service temporarily unavailable. Please try again.`;
      }
      return `Unable to ${action} item right now.`;
    }
    return `Unable to ${action} item right now.`;
  }
}
