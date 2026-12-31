import { Type } from '@angular/core';
import { Route, Routes } from '@angular/router';
import { FEATURE_MODULES } from './core/config/feature-modules.config';
import { ShellComponent } from './layouts/shell/shell.component';

const FEATURE_LOADERS: Readonly<Record<string, () => Promise<Type<unknown>>>> = {
  overview: () =>
    import('./features/overview/overview.component').then((m) => m.OverviewComponent),
  security: () =>
    import('./features/security/security.component').then((m) => m.SecurityComponent),
  network: () =>
    import('./features/network/network.component').then((m) => m.NetworkComponent),
  firewall: () =>
    import('./features/firewall/firewall.component').then((m) => m.FirewallComponent),
  threats: () =>
    import('./features/threats/threats.component').then((m) => m.ThreatsComponent),
  runtime: () =>
    import('./features/runtime/runtime.component').then((m) => m.RuntimeComponent),
  flows: () => import('./features/flows/flows.component').then((m) => m.FlowsComponent),
  observability: () =>
    import('./features/observability/observability.component').then(
      (m) => m.ObservabilityComponent
    ),
  metrics: () =>
    import('./features/metrics/metrics.component').then((m) => m.MetricsComponent),
  logs: () => import('./features/logs/logs.component').then((m) => m.LogsComponent),
  events: () => import('./features/events/events.component').then((m) => m.EventsComponent),
  kubernetes: () =>
    import('./features/kubernetes/kubernetes.component').then((m) => m.KubernetesComponent),
  xdr: () => import('./features/xdr/xdr.component').then((m) => m.XdrComponent),
  incidents: () =>
    import('./features/incidents/incidents.component').then((m) => m.IncidentsComponent),
  'threat-intelligence': () =>
    import('./features/threat-intelligence/threat-intelligence.component').then(
      (m) => m.ThreatIntelligenceComponent
    ),
  soar: () => import('./features/soar/soar.component').then((m) => m.SoarComponent),
  administration: () =>
    import('./features/administration/administration.component').then(
      (m) => m.AdministrationComponent
    ),
};

const featureRoutes: Route[] = FEATURE_MODULES.map((meta) => ({
  path: meta.path,
  loadComponent:
    FEATURE_LOADERS[meta.path] ??
    (() => import('./shared/components/module-view.component').then((m) => m.ModuleViewComponent)),
}));

export const routes: Routes = [
  {
    path: '',
    component: ShellComponent,
    children: [{ path: '', redirectTo: 'overview', pathMatch: 'full' }, ...featureRoutes],
  },
];
