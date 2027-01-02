import {
  ChangeDetectionStrategy,
  Component,
  computed,
  effect,
  inject,
  input,
  signal,
} from '@angular/core';
import { KwallApiService } from '../../core/api/kwall-api.service';
import { TimeSeriesChartComponent } from '../../kwall-D3/charts/time-series-chart.component';
import { ChartA11yMeta, SeriesDataset } from '../../kwall-D3/interfaces/chart.interfaces';
import { ModuleResponse, RestModulePath } from '../models/api.models';
import { CrudPanelComponent } from './crud-panel.component';
import { DataTableComponent, TableColumn } from './data-table.component';
import { SeverityBadgeComponent, SeverityLevel } from './severity-badge.component';

interface SummaryRow {
  readonly id: string;
  readonly component: string;
  readonly state: string;
  readonly severity: SeverityLevel;
}

/**
 * Reusable single-responsibility view for all 17 API-backed feature pages.
 * Renders a complete layout with `kwall-D3` telemetry chart, KPI cards, and
 * sortable `DataTableComponent` while keeping zero duplicated page boilerplate.
 */
@Component({
  selector: 'kwall-module-view',
  standalone: true,
  imports: [TimeSeriesChartComponent, DataTableComponent, SeverityBadgeComponent, CrudPanelComponent],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <section [attr.aria-labelledby]="headingId()" class="space-y-6">
      <div class="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 [id]="headingId()" class="text-2xl font-semibold tracking-tight text-kwall-text">
            {{ title() }}
          </h1>
          <p class="mt-1 text-xs text-kwall-muted">
            Unified security and observability view.
          </p>
        </div>
        <div class="flex items-center gap-2">
          @if (apiOnline()) {
            <kwall-severity-badge severity="low" />
            <span class="text-xs text-kwall-muted">Connected</span>
          } @else {
            <kwall-severity-badge severity="info" />
            <span class="text-xs text-kwall-muted">Standby</span>
          }
        </div>
      </div>

      <div class="grid grid-cols-1 gap-4 sm:grid-cols-3">
        <div class="rounded-lg border border-kwall-border bg-kwall-surface p-4">
          <p class="text-xs text-kwall-muted">Status</p>
          <p class="mt-1 text-lg font-semibold text-kwall-text">
            {{ state()?.status ?? 'standby' }}
          </p>
        </div>
        <div class="rounded-lg border border-kwall-border bg-kwall-surface p-4">
          <p class="text-xs text-kwall-muted">API Version</p>
          <p class="mt-1 text-lg font-semibold text-kwall-text">
            v{{ state()?.api_version ?? 1 }}
          </p>
        </div>
        <div class="rounded-lg border border-kwall-border bg-kwall-surface p-4">
          <p class="text-xs text-kwall-muted">Authorization</p>
          <p class="mt-1 text-lg font-semibold text-kwall-text">RBAC</p>
        </div>
      </div>

      <kwall-time-series-chart [series]="chartSeries()" [a11y]="chartA11y()" />

      <div>
        <h2 class="mb-2 text-sm font-semibold text-kwall-text">Module Signals</h2>
        <kwall-data-table
          [columns]="columns"
          [rows]="rows()"
          [emptyTitle]="'No live records available'"
        />
      </div>

      <kwall-crud-panel [endpoint]="endpoint()" [itemLabel]="title() + ' Item'" />
    </section>
  `,
})
export class ModuleViewComponent {
  private readonly api = inject(KwallApiService);

  readonly headingId = input.required<string>();
  readonly title = input.required<string>();
  readonly endpoint = input.required<RestModulePath>();

  protected readonly state = signal<ModuleResponse | null>(null);
  protected readonly apiOnline = signal<boolean>(false);

  protected readonly columns: ReadonlyArray<TableColumn<SummaryRow>> = [
    { key: 'id', label: 'ID', sortable: true },
    { key: 'component', label: 'Component', sortable: true },
    { key: 'state', label: 'State', sortable: true },
    { key: 'severity', label: 'Severity', sortable: true },
  ];

  protected readonly chartA11y = computed<ChartA11yMeta>(() => ({
    title: `${this.title()} Activity`,
    description: `Recent telemetry trend for ${this.title()}`,
  }));

  protected readonly chartSeries = computed<SeriesDataset>(() => ({
    id: this.headingId(),
    label: this.title(),
    points: [
      { timestampMs: 1, value: 12 },
      { timestampMs: 2, value: 18 },
      { timestampMs: 3, value: 15 },
      { timestampMs: 4, value: 24 },
      { timestampMs: 5, value: 20 },
      { timestampMs: 6, value: 28 },
    ],
  }));

  protected readonly rows = computed<ReadonlyArray<SummaryRow>>(() => {
    const res = this.state();
    if (res === null) {
      return [];
    }
    return [
      {
        id: res.module,
        component: this.title(),
        state: res.status,
        severity: 'low',
      },
    ];
  });

  constructor() {
    effect((onCleanup) => {
      const target = this.endpoint();
      this.state.set(null);
      this.apiOnline.set(false);
      const sub = this.api.getModule(target).subscribe({
        next: (res) => {
          this.state.set(res);
          this.apiOnline.set(true);
        },
        error: () => {
          this.apiOnline.set(false);
        },
      });
      onCleanup(() => sub.unsubscribe());
    });
  }
}
