import { ChangeDetectionStrategy, Component, signal } from '@angular/core';
import { CrudPanelComponent } from '../../shared/components/crud-panel.component';
import { DataTableComponent, TableColumn } from '../../shared/components/data-table.component';

interface IncidentRow {
  readonly id: string;
  readonly title: string;
  readonly severity: string;
  readonly status: string;
}

@Component({
  selector: 'kwall-incidents',
  standalone: true,
  imports: [DataTableComponent, CrudPanelComponent],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <section aria-labelledby="incidents-heading" class="kwall-container space-y-6">
      <header>
        <h1 id="incidents-heading" class="text-2xl font-semibold">Incident Management</h1>
        <p class="mt-1 text-xs text-kwall-muted">
          Lifecycle tracking: Open → Triaging → Contained → Resolved.
        </p>
      </header>
      <kwall-data-table
        [columns]="columns"
        [rows]="incidents()"
        emptyTitle="No open incidents"
      />
      <kwall-crud-panel endpoint="/api/v1/incidents" itemLabel="Incident" />
    </section>
  `,
})
export class IncidentsComponent {
  protected readonly incidents = signal<ReadonlyArray<IncidentRow>>([]);
  protected readonly columns: ReadonlyArray<TableColumn<IncidentRow>> = [
    { key: 'id', label: 'Incident ID', sortable: true },
    { key: 'title', label: 'Title', sortable: true },
    { key: 'severity', label: 'Severity', sortable: true },
    { key: 'status', label: 'Status', sortable: true },
  ];
}
