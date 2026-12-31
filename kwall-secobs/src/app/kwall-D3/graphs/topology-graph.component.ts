import { ChangeDetectionStrategy, Component, input, signal } from '@angular/core';
import {
  ChartA11yMeta,
  TopologyEdge,
  TopologyNode,
} from '../interfaces/chart.interfaces';
import { BytesPipe } from '../../shared/pipes/bytes.pipe';

/**
 * Reusable accessible topology summary & edge table component for
 * service dependencies, network flows, and XDR correlation views.
 */
@Component({
  selector: 'kwall-topology-graph',
  standalone: true,
  imports: [BytesPipe],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <section
      class="rounded-lg border border-kwall-border bg-kwall-surface p-4"
      [attr.aria-label]="a11y().title"
    >
      <div class="mb-3 flex items-center justify-between gap-2">
        <h2 class="text-sm font-semibold text-kwall-text">{{ a11y().title }}</h2>
        <span class="tabular-metrics text-xs text-kwall-muted">
          {{ nodes().length }} nodes · {{ edges().length }} edges
        </span>
      </div>
      @if (edges().length === 0) {
        <p class="py-6 text-center text-xs text-kwall-muted">No observed service flows</p>
      } @else {
        <div class="overflow-x-auto">
          <table class="w-full text-left text-xs text-kwall-text">
            <thead>
              <tr class="border-b border-kwall-border text-kwall-muted">
                <th class="py-1.5 pr-4">Source</th>
                <th class="py-1.5 pr-4">Target</th>
                <th class="py-1.5 pr-4">Volume</th>
                <th class="py-1.5">Action</th>
              </tr>
            </thead>
            <tbody>
              @for (edge of edges(); track edgeKey(edge)) {
                <tr
                  tabindex="0"
                  role="row"
                  [attr.aria-selected]="selectedEdge() === edgeKey(edge)"
                  class="cursor-pointer border-b border-kwall-border/50 transition-colors hover:bg-kwall-bg/40 focus-visible:bg-kwall-bg/60"
                  [class.bg-kwall-bg]="selectedEdge() === edgeKey(edge)"
                  (click)="toggleEdge(edge)"
                  (keydown.enter)="toggleEdge(edge)"
                  (keydown.space)="toggleEdge(edge); $event.preventDefault()"
                >
                  <td class="py-1.5 pr-4">{{ edge.source }}</td>
                  <td class="py-1.5 pr-4">{{ edge.target }}</td>
                  <td class="tabular-metrics py-1.5 pr-4">{{ edge.bytes | kwallBytes }}</td>
                  <td class="py-1.5">
                    <span
                      class="badge"
                      [class.badge-critical]="edge.blocked"
                      [class.badge-low]="!edge.blocked"
                    >
                      {{ edge.blocked ? 'Blocked' : 'Allowed' }}
                    </span>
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
export class TopologyGraphComponent {
  readonly nodes = input.required<ReadonlyArray<TopologyNode>>();
  readonly edges = input.required<ReadonlyArray<TopologyEdge>>();
  readonly a11y = input.required<ChartA11yMeta>();

  protected readonly selectedEdge = signal<string | null>(null);

  protected edgeKey(edge: TopologyEdge): string {
    return `${edge.source}->${edge.target}`;
  }

  protected toggleEdge(edge: TopologyEdge): void {
    const key = this.edgeKey(edge);
    this.selectedEdge.set(this.selectedEdge() === key ? null : key);
  }
}
