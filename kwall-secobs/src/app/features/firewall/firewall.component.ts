import { ChangeDetectionStrategy, Component, inject, signal } from '@angular/core';
import { KwallApiService } from '../../core/api/kwall-api.service';
import { DataTableComponent, TableColumn } from '../../shared/components/data-table.component';
import { ResourceItem } from '../../shared/models/api.models';

@Component({
  selector: 'kwall-firewall',
  standalone: true,
  imports: [DataTableComponent],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <section aria-labelledby="firewall-heading" class="kwall-container space-y-6">
      <header>
        <h1 id="firewall-heading" class="text-2xl font-semibold">Firewall Management</h1>
        <p class="mt-1 text-xs text-kwall-muted">
          Fast-path XDP/TC firewall rules backed by <code class="kwall-code">/api/v1/firewall/items</code>.
        </p>
      </header>

      <form
        class="kwall-card flex flex-wrap items-end gap-3"
        (submit)="addRule($event, ruleNameInput.value); ruleNameInput.value = ''"
      >
        <div class="min-w-60 flex-1">
          <label for="fw-rule-name" class="kwall-label">New Firewall Rule Name</label>
          <input
            #ruleNameInput
            id="fw-rule-name"
            type="text"
            class="kwall-input"
            placeholder="e.g. allow-https-ingress"
            required
          />
        </div>
        <button type="submit" class="kwall-btn kwall-btn-primary">Create Rule</button>
      </form>

      @if (feedback(); as msg) {
        <p role="status" aria-live="polite" class="text-xs text-kwall-muted">{{ msg }}</p>
      }

      <kwall-data-table
        [columns]="columns"
        [rows]="rules()"
        emptyTitle="No firewall rules loaded (start kwall-api on :8080 for live CRUD)"
      />
    </section>
  `,
})
export class FirewallComponent {
  private readonly api = inject(KwallApiService);
  protected readonly rules = signal<ReadonlyArray<ResourceItem>>([]);
  protected readonly feedback = signal<string | null>(null);

  protected readonly columns: ReadonlyArray<TableColumn<ResourceItem>> = [
    { key: 'id', label: 'ID', sortable: true },
    { key: 'name', label: 'Rule Name', sortable: true },
    { key: 'enabled', label: 'Enabled', sortable: true },
    { key: 'version', label: 'Version', sortable: true },
  ];

  constructor() {
    this.reload();
  }

  protected reload(): void {
    this.api.list('/api/v1/firewall').subscribe({
      next: (items) => this.rules.set(items),
      error: () => this.feedback.set('API offline — live firewall CRUD unavailable.'),
    });
  }

  protected addRule(event: Event, rawName: string): void {
    event.preventDefault();
    const name = rawName.trim();
    if (!name) {
      return;
    }
    this.api.create('/api/v1/firewall', { name, enabled: true }).subscribe({
      next: () => {
        this.feedback.set(`Created rule "${name}".`);
        this.reload();
      },
      error: () => this.feedback.set('Unable to create rule (check API & RBAC role).'),
    });
  }
}
