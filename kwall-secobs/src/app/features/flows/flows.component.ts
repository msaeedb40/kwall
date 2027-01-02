import { ChangeDetectionStrategy, Component, computed, signal } from '@angular/core';
import { CrudPanelComponent } from '../../shared/components/crud-panel.component';
import { TopologyGraphComponent } from '../../kwall-D3/graphs/topology-graph.component';
import { ChartA11yMeta, TopologyEdge, TopologyNode } from '../../kwall-D3/interfaces/chart.interfaces';

@Component({
  selector: 'kwall-flows',
  standalone: true,
  imports: [TopologyGraphComponent, CrudPanelComponent],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <section aria-labelledby="flows-heading" class="kwall-container space-y-6">
      <header class="flex flex-wrap items-end justify-between gap-3">
        <div>
          <h1 id="flows-heading" class="text-2xl font-semibold">Flow Analytics</h1>
          <p class="mt-1 text-xs text-kwall-muted">
            Connection lifecycle, volume, and blocked flows reported by <code class="kwall-code">kwall-flow</code>.
          </p>
        </div>
        <div class="w-64">
          <label for="flow-filter" class="kwall-label">Filter Flows</label>
          <input
            id="flow-filter"
            type="search"
            class="kwall-input"
            placeholder="Filter by source or target…"
            (input)="onFilterInput($event)"
          />
        </div>
      </header>

      <kwall-topology-graph [nodes]="nodes()" [edges]="filteredEdges()" [a11y]="a11y" />
      <kwall-crud-panel endpoint="/api/v1/flows" itemLabel="Flow Policy" />
    </section>
  `,
})
export class FlowsComponent {
  protected readonly query = signal<string>('');
  protected readonly a11y: ChartA11yMeta = {
    title: 'Network Flow Topology',
    description: 'Observed ingress and egress service flows.',
  };

  protected readonly nodes = signal<ReadonlyArray<TopologyNode>>([
    { id: 'ingress-edge', label: 'Ingress Edge', kind: 'external', riskScore: 30 },
    { id: 'envoy-gateway', label: 'Envoy Gateway', kind: 'service', riskScore: 10 },
    { id: 'kwall-api', label: 'kwall-api', kind: 'service', riskScore: 8 },
    { id: 'blocked-peer', label: '203.0.113.9', kind: 'external', riskScore: 90 },
  ]);

  private readonly allEdges: ReadonlyArray<TopologyEdge> = [
    { source: 'ingress-edge', target: 'envoy-gateway', bytes: 1_048_576, blocked: false },
    { source: 'envoy-gateway', target: 'kwall-api', bytes: 512_000, blocked: false },
    { source: 'blocked-peer', target: 'envoy-gateway', bytes: 4_096, blocked: true },
  ];

  protected onFilterInput(event: Event): void {
    const target = event.target;
    if (target instanceof HTMLInputElement) {
      this.query.set(target.value);
    }
  }

  protected readonly filteredEdges = computed<ReadonlyArray<TopologyEdge>>(() => {
    const q = this.query().trim().toLowerCase();
    if (!q) {
      return this.allEdges;
    }
    return this.allEdges.filter(
      (e) => e.source.toLowerCase().includes(q) || e.target.toLowerCase().includes(q)
    );
  });
}
