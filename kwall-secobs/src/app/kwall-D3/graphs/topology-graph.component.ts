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
        <span class="text-xs text-kwall-muted">
          {{ nodes().length }} nodes · {{ edges().length }} edges
        </span>
      </div>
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
            @for (edge of edges(); track edge.source + '->' + edge.target) {
              <tr
                class="cursor-pointer border-b border-kwall-border/50 hover:bg-kwall-bg/40"
                [class.bg-kwall-bg]="selectedEdge() === edge.source + '->' + edge.target"
                (click)="selectedEdge.set(edge.source + '->' + edge.target)"
              >
                <td class="py-1.5 pr-4">{{ edge.source }}</td>
                <td class="py-1.5 pr-4">{{ edge.target }}</td>
                <td class="py-1.5 pr-4">{{ edge.bytes | kwallBytes }}</td>
                <td class="py-1.5">{{ edge.blocked ? 'Blocked' : 'Allowed' }}</td>
              </tr>
            }
          </tbody>
        </table>
      </div>
    </section>
  `,
})
export class TopologyGraphComponent {
  readonly nodes = input.required<ReadonlyArray<TopologyNode>>();
  readonly edges = input.required<ReadonlyArray<TopologyEdge>>();
  readonly a11y = input.required<ChartA11yMeta>();

  protected readonly selectedEdge = signal<string | null>(null);
}
