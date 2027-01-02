import { ChangeDetectionStrategy, Component, signal } from '@angular/core';
import { CrudPanelComponent } from '../../shared/components/crud-panel.component';
import { DataTableComponent, TableColumn } from '../../shared/components/data-table.component';

interface PlaybookRow {
  readonly id: string;
  readonly name: string;
  readonly action: string;
  readonly mode: string;
}

@Component({
  selector: 'kwall-soar',
  standalone: true,
  imports: [DataTableComponent, CrudPanelComponent],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <section aria-labelledby="soar-heading" class="kwall-container space-y-6">
      <header>
        <h1 id="soar-heading" class="text-2xl font-semibold">SOAR</h1>
        <p class="mt-1 text-xs text-kwall-muted">
          Playbooks and RBAC-authorized response orchestration (defaults to dry-run).
        </p>
      </header>
      <kwall-data-table
        [columns]="columns"
        [rows]="playbooks()"
        emptyTitle="No playbooks registered"
      />
      <kwall-crud-panel endpoint="/api/v1/soar" itemLabel="Playbook" />
    </section>
  `,
})
export class SoarComponent {
  protected readonly playbooks = signal<ReadonlyArray<PlaybookRow>>([
    {
      id: 'pb-block-ip',
      name: 'Block Malicious IP',
      action: 'block_ip',
      mode: 'dry-run',
    },
    {
      id: 'pb-isolate-pod',
      name: 'Isolate Workload',
      action: 'isolate_workload',
      mode: 'dry-run',
    },
  ]);

  protected readonly columns: ReadonlyArray<TableColumn<PlaybookRow>> = [
    { key: 'id', label: 'Playbook ID', sortable: true },
    { key: 'name', label: 'Name', sortable: true },
    { key: 'action', label: 'Action', sortable: true },
    { key: 'mode', label: 'Execution Mode', sortable: true },
  ];
}
