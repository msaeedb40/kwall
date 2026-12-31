import { ChangeDetectionStrategy, Component, computed, input, signal } from '@angular/core';
import { EmptyStateComponent } from './empty-state.component';

export interface TableColumn<T> {
  readonly key: keyof T & string;
  readonly label: string;
  readonly sortable?: boolean;
}

export type SortDirection = 'asc' | 'desc';

/**
 * Reusable generic typed table with accessible `aria-sort` controls.
 * Avoids duplicating table markup/sorting logic across feature modules.
 */
@Component({
  selector: 'kwall-data-table',
  standalone: true,
  imports: [EmptyStateComponent],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    @if (sortedRows().length === 0) {
      <kwall-empty-state [title]="emptyTitle()" />
    } @else {
      <div class="overflow-x-auto rounded-lg border border-kwall-border bg-kwall-surface">
        <table class="w-full text-left text-xs text-kwall-text">
          <thead>
            <tr class="border-b border-kwall-border text-kwall-muted">
              @for (col of columns(); track col.key) {
                <th
                  scope="col"
                  class="px-3 py-2 font-medium"
                  [attr.aria-sort]="ariaSort(col.key)"
                >
                  @if (col.sortable) {
                    <button
                      type="button"
                      class="inline-flex items-center gap-1 hover:text-kwall-text"
                      (click)="toggleSort(col.key)"
                    >
                      <span>{{ col.label }}</span>
                      @if (sortKey() === col.key) {
                        <span aria-hidden="true">{{ sortDir() === 'asc' ? '↑' : '↓' }}</span>
                      }
                    </button>
                  } @else {
                    {{ col.label }}
                  }
                </th>
              }
            </tr>
          </thead>
          <tbody>
            @for (row of sortedRows(); track $index) {
              <tr class="border-b border-kwall-border/50 hover:bg-kwall-bg/40">
                @for (col of columns(); track col.key) {
                  <td class="px-3 py-2">{{ cellValue(row, col.key) }}</td>
                }
              </tr>
            }
          </tbody>
        </table>
      </div>
    }
  `,
})
export class DataTableComponent<T extends object> {
  readonly columns = input.required<ReadonlyArray<TableColumn<T>>>();
  readonly rows = input.required<ReadonlyArray<T>>();
  readonly emptyTitle = input<string>('No records found');

  protected readonly sortKey = signal<(keyof T & string) | null>(null);
  protected readonly sortDir = signal<SortDirection>('asc');

  protected readonly sortedRows = computed<ReadonlyArray<T>>(() => {
    const key = this.sortKey();
    const list = this.rows();
    if (key === null) {
      return list;
    }
    const factor = this.sortDir() === 'asc' ? 1 : -1;
    return [...list].sort((a, b) => {
      const av = String(a[key] ?? '');
      const bv = String(b[key] ?? '');
      return av.localeCompare(bv, undefined, { numeric: true, sensitivity: 'base' }) * factor;
    });
  });

  protected toggleSort(key: keyof T & string): void {
    if (this.sortKey() === key) {
      this.sortDir.set(this.sortDir() === 'asc' ? 'desc' : 'asc');
      return;
    }
    this.sortKey.set(key);
    this.sortDir.set('asc');
  }

  protected ariaSort(key: keyof T & string): 'ascending' | 'descending' | 'none' {
    if (this.sortKey() !== key) {
      return 'none';
    }
    return this.sortDir() === 'asc' ? 'ascending' : 'descending';
  }

  protected cellValue(row: T, key: keyof T & string): string {
    return String(row[key] ?? '');
  }
}
