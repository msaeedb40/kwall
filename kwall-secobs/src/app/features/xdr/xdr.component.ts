import { ChangeDetectionStrategy, Component, signal } from '@angular/core';
import { TopologyGraphComponent } from '../../kwall-D3/graphs/topology-graph.component';
import { ChartA11yMeta, TopologyEdge, TopologyNode } from '../../kwall-D3/interfaces/chart.interfaces';
import { CrudPanelComponent } from '../../shared/components/crud-panel.component';
import { DataTableComponent, TableColumn } from '../../shared/components/data-table.component';

interface XdrCorrelationRow {
  readonly id: string;
  readonly correlationKey: string;
  readonly mitre: string;
  readonly riskScore: number;
}

@Component({
  selector: 'kwall-xdr',
  standalone: true,
  imports: [TopologyGraphComponent, DataTableComponent, CrudPanelComponent],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <section aria-labelledby="xdr-heading" class="kwall-container space-y-6">
      <header>
        <h1 id="xdr-heading" class="text-2xl font-semibold">XDR</h1>
        <p class="mt-1 text-xs text-kwall-muted">
          Cross-domain correlation linking network flows, process execution, and observability signals.
        </p>
      </header>
      <kwall-topology-graph [nodes]="nodes()" [edges]="edges()" [a11y]="a11y" />
      <kwall-data-table
        [columns]="columns"
        [rows]="rows()"
        emptyTitle="No active XDR correlations"
      />
      <kwall-crud-panel endpoint="/api/v1/xdr" itemLabel="XDR Rule" />
    </section>
  `,
})
export class XdrComponent {
  protected readonly a11y: ChartA11yMeta = {
    title: 'Correlation Graph',
    description: 'Cross-domain relationships between alerts and workloads.',
  };
  protected readonly nodes = signal<ReadonlyArray<TopologyNode>>([]);
  protected readonly edges = signal<ReadonlyArray<TopologyEdge>>([]);
  protected readonly rows = signal<ReadonlyArray<XdrCorrelationRow>>([]);
  protected readonly columns: ReadonlyArray<TableColumn<XdrCorrelationRow>> = [
    { key: 'id', label: 'ID', sortable: true },
    { key: 'correlationKey', label: 'Correlation Key', sortable: true },
    { key: 'mitre', label: 'MITRE ATT&CK', sortable: true },
    { key: 'riskScore', label: 'Risk Score', sortable: true },
  ];
}
