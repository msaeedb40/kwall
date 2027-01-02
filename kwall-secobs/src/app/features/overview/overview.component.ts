import { ChangeDetectionStrategy, Component, signal } from '@angular/core';
import { TimeSeriesChartComponent } from '../../kwall-D3/charts/time-series-chart.component';
import { TopologyGraphComponent } from '../../kwall-D3/graphs/topology-graph.component';
import {
  ChartA11yMeta,
  SeriesDataset,
  TopologyEdge,
  TopologyNode,
} from '../../kwall-D3/interfaces/chart.interfaces';
import { CrudPanelComponent } from '../../shared/components/crud-panel.component';
import { SeverityBadgeComponent } from '../../shared/components/severity-badge.component';

@Component({
  selector: 'kwall-overview',
  standalone: true,
  imports: [TimeSeriesChartComponent, TopologyGraphComponent, SeverityBadgeComponent, CrudPanelComponent],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <section aria-labelledby="overview-heading" class="kwall-container space-y-6">
      <header class="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 id="overview-heading" class="text-2xl font-semibold">Security Overview</h1>
          <p class="mt-1 text-xs text-kwall-muted">
            Unified eBPF security posture, network flows, and observability summary.
          </p>
        </div>
        <kwall-severity-badge severity="low" />
      </header>

      <div class="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <div class="kwall-card">
          <p class="text-xs text-kwall-muted">Active eBPF Hooks</p>
          <p class="tabular-metrics mt-1 text-2xl font-semibold">5</p>
        </div>
        <div class="kwall-card">
          <p class="text-xs text-kwall-muted">Enforcement Mode</p>
          <p class="mt-1 text-2xl font-semibold">Audit</p>
        </div>
        <div class="kwall-card">
          <p class="text-xs text-kwall-muted">Authorization</p>
          <p class="mt-1 text-2xl font-semibold">RBAC</p>
        </div>
        <div class="kwall-card">
          <p class="text-xs text-kwall-muted">Open Incidents</p>
          <p class="tabular-metrics mt-1 text-2xl font-semibold">0</p>
        </div>
      </div>

      <kwall-time-series-chart [series]="threatSeries()" [a11y]="chartA11y" />
      <kwall-topology-graph [nodes]="nodes()" [edges]="edges()" [a11y]="topologyA11y" />
      <kwall-crud-panel endpoint="/api/v1/dashboard" itemLabel="Overview Policy" />
    </section>
  `,
})
export class OverviewComponent {
  protected readonly chartA11y: ChartA11yMeta = {
    title: 'Security & Telemetry Events',
    description: 'Recent event volume across network, process, and kernel hooks.',
  };

  protected readonly topologyA11y: ChartA11yMeta = {
    title: 'Top Service Flows',
    description: 'Active workload communication observed by kwall-flow.',
  };

  protected readonly threatSeries = signal<SeriesDataset>({
    id: 'overview-events',
    label: 'Events / min',
    points: [
      { timestampMs: 1, value: 18 },
      { timestampMs: 2, value: 24 },
      { timestampMs: 3, value: 19 },
      { timestampMs: 4, value: 31 },
      { timestampMs: 5, value: 26 },
      { timestampMs: 6, value: 29 },
    ],
  });

  protected readonly nodes = signal<ReadonlyArray<TopologyNode>>([
    { id: 'envoy-gateway', label: 'Envoy Gateway', kind: 'service', riskScore: 10 },
    { id: 'kwall-api', label: 'kwall-api', kind: 'service', riskScore: 8 },
    { id: 'postgres', label: 'PostgreSQL', kind: 'service', riskScore: 5 },
  ]);

  protected readonly edges = signal<ReadonlyArray<TopologyEdge>>([
    { source: 'envoy-gateway', target: 'kwall-api', bytes: 245_760, blocked: false },
    { source: 'kwall-api', target: 'postgres', bytes: 81_920, blocked: false },
  ]);
}
