import {
  ChangeDetectionStrategy,
  Component,
  OnDestroy,
  OnInit,
  inject,
  signal,
} from '@angular/core';
import { Subscription } from 'rxjs';
import { KwallWsService } from '../../core/websocket/kwall-ws.service';
import { SparklineComponent } from '../../kwall-D3/charts/sparkline.component';
import { TimeSeriesChartComponent } from '../../kwall-D3/charts/time-series-chart.component';
import { TopologyGraphComponent } from '../../kwall-D3/graphs/topology-graph.component';
import {
  ChartA11yMeta,
  SeriesDataset,
  TopologyEdge,
  TopologyNode,
} from '../../kwall-D3/interfaces/chart.interfaces';
import { CrudPanelComponent } from '../../shared/components/crud-panel.component';
import { EmptyStateComponent } from '../../shared/components/empty-state.component';
import { SeverityBadgeComponent } from '../../shared/components/severity-badge.component';
import { WsFrame } from '../../shared/models/api.models';

type WsConnectionState = 'connecting' | 'live' | 'standby';

@Component({
  selector: 'kwall-overview',
  standalone: true,
  imports: [
    TimeSeriesChartComponent,
    TopologyGraphComponent,
    SparklineComponent,
    SeverityBadgeComponent,
    CrudPanelComponent,
    EmptyStateComponent,
  ],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <section aria-labelledby="overview-heading" class="kwall-container space-y-6">
      <header class="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 id="overview-heading" class="text-2xl font-semibold">Security Overview</h1>
          <p class="mt-1 text-xs text-kwall-muted">
            Unified eBPF security posture, network flows, and real-time observability summary.
          </p>
        </div>
        <div class="flex items-center gap-2">
          <span
            class="badge"
            [class.badge-low]="wsState() === 'live'"
            [class.badge-trace]="wsState() === 'connecting'"
            [class.badge-medium]="wsState() === 'standby'"
          >
            {{ wsState() === 'live' ? 'WS Live' : wsState() === 'connecting' ? 'Connecting WS…' : 'WS Standby' }}
          </span>
          <kwall-severity-badge severity="low" />
        </div>
      </header>

      <div class="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <div class="kwall-card border-t-2 border-t-kwall-accent">
          <div class="flex items-start justify-between gap-2">
            <div>
              <p class="text-xs text-kwall-muted">Active eBPF Hooks</p>
              <p class="tabular-metrics mt-1 text-2xl font-semibold">4</p>
              <p class="mt-1 text-[11px] text-kwall-muted">XDP · TC · Tracepoint · Kprobe</p>
            </div>
            <kwall-sparkline [values]="hooksTrend()" label="Active eBPF hooks trend" color="#38bdf8" />
          </div>
        </div>
        <div class="kwall-card border-t-2 border-t-teal-500">
          <div class="flex items-start justify-between gap-2">
            <div>
              <p class="text-xs text-kwall-muted">Enforcement Mode</p>
              <p class="mt-1 text-2xl font-semibold">Audit</p>
              <p class="mt-1 text-[11px] text-kwall-muted">Fail-safe kernel default</p>
            </div>
            <kwall-sparkline [values]="auditTrend()" label="Audit checks trend" color="#5eead4" />
          </div>
        </div>
        <div class="kwall-card border-t-2 border-t-sky-500">
          <div class="flex items-start justify-between gap-2">
            <div>
              <p class="text-xs text-kwall-muted">Authorization</p>
              <p class="mt-1 text-2xl font-semibold">RBAC</p>
              <p class="mt-1 text-[11px] text-kwall-muted">4 roles · no ABAC</p>
            </div>
            <kwall-sparkline [values]="rbacTrend()" label="RBAC policy checks trend" color="#0284c7" />
          </div>
        </div>
        <div class="kwall-card border-t-2 border-t-amber-500">
          <div class="flex items-start justify-between gap-2">
            <div>
              <p class="text-xs text-kwall-muted">Open Incidents</p>
              <p class="tabular-metrics mt-1 text-2xl font-semibold">0</p>
              <p class="mt-1 text-[11px] text-kwall-muted">Last 24h correlated XDR</p>
            </div>
            <kwall-sparkline [values]="incidentTrend()" label="Open incidents trend" color="#d97706" />
          </div>
        </div>
      </div>

      <div class="grid grid-cols-1 gap-4 lg:grid-cols-12">
        <div class="lg:col-span-7">
          <kwall-time-series-chart [series]="threatSeries()" [a11y]="chartA11y" />
        </div>
        <div class="lg:col-span-5">
          <kwall-topology-graph [nodes]="nodes()" [edges]="edges()" [a11y]="topologyA11y" />
        </div>
      </div>

      <section aria-labelledby="live-events-heading" class="kwall-card space-y-3">
        <div class="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 id="live-events-heading" class="text-sm font-semibold text-kwall-text">
              Live Event Stream
            </h2>
            <p class="text-[11px] text-kwall-muted">
              Subscribed to <code class="kwall-code">/ws/v1/events</code>
            </p>
          </div>
          <span class="tabular-metrics text-[11px] text-kwall-muted">
            {{ liveEvents().length }} / 8 buffered
          </span>
        </div>

        @if (liveEvents().length === 0) {
          <kwall-empty-state
            title="Waiting for live kernel & API events"
            description="Start kwall-api on :8080 to stream real-time WebSocket frames here."
          />
        } @else {
          <ul class="m-0 list-none divide-y divide-kwall-border p-0 text-xs">
            @for (ev of liveEvents(); track ev.event_id) {
              <li class="flex flex-wrap items-center justify-between gap-2 py-2">
                <div class="flex items-center gap-2">
                  <span class="badge badge-info">{{ ev.stream }}</span>
                  <code class="font-mono text-[11px] text-kwall-text">{{ ev.event_id }}</code>
                </div>
                <span class="tabular-metrics font-mono text-[11px] text-kwall-muted">
                  {{ ev.timestamp_ns }} ns
                </span>
              </li>
            }
          </ul>
        }
      </section>

      <kwall-crud-panel endpoint="/api/v1/dashboard" itemLabel="Overview Policy" />
    </section>
  `,
})
export class OverviewComponent implements OnInit, OnDestroy {
  private readonly ws = inject(KwallWsService);
  private wsSub: Subscription | null = null;

  protected readonly wsState = signal<WsConnectionState>('connecting');
  protected readonly liveEvents = signal<ReadonlyArray<WsFrame>>([]);

  protected readonly hooksTrend = signal<ReadonlyArray<number>>([2, 2, 3, 3, 4, 4]);
  protected readonly auditTrend = signal<ReadonlyArray<number>>([14, 18, 16, 22, 20, 24]);
  protected readonly rbacTrend = signal<ReadonlyArray<number>>([9, 12, 11, 14, 16, 15]);
  protected readonly incidentTrend = signal<ReadonlyArray<number>>([2, 1, 1, 0, 0, 0]);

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

  ngOnInit(): void {
    this.wsSub = this.ws
      .stream('/ws/v1/events', { maxReconnectAttempts: 2, initialBackoffMs: 1500 })
      .subscribe({
        next: (frame) => {
          this.wsState.set('live');
          this.liveEvents.update((prev) => [frame, ...prev].slice(0, 8));
        },
        error: () => {
          this.wsState.set('standby');
        },
        complete: () => {
          if (this.wsState() !== 'live') {
            this.wsState.set('standby');
          }
        },
      });
  }

  ngOnDestroy(): void {
    this.wsSub?.unsubscribe();
    this.wsSub = null;
  }
}
