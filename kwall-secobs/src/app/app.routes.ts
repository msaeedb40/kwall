import { Type } from '@angular/core';
import { Route, Routes } from '@angular/router';
import { FEATURE_MODULES } from './core/config/feature-modules.config';
import { ShellComponent } from './layouts/shell/shell.component';

const CUSTOM_FEATURE_LOADERS: Readonly<Record<string, () => Promise<Type<unknown>>>> = {
  overview: () =>
    import('./features/overview/overview.component').then((m) => m.OverviewComponent),
  firewall: () =>
    import('./features/firewall/firewall.component').then((m) => m.FirewallComponent),
  flows: () => import('./features/flows/flows.component').then((m) => m.FlowsComponent),
  xdr: () => import('./features/xdr/xdr.component').then((m) => m.XdrComponent),
  incidents: () =>
    import('./features/incidents/incidents.component').then((m) => m.IncidentsComponent),
  soar: () => import('./features/soar/soar.component').then((m) => m.SoarComponent),
};

const featureRoutes: Route[] = FEATURE_MODULES.map((meta) => {
  const customLoader = CUSTOM_FEATURE_LOADERS[meta.path];
  return {
    path: meta.path,
    data: {
      headingId: `${meta.path}-heading`,
      title: meta.title,
      endpoint: meta.endpoint,
    },
    loadComponent:
      customLoader ??
      (() =>
        import('./shared/components/module-view.component').then((m) => m.ModuleViewComponent)),
  };
});

/**
 * Data-driven lazy routes from `FEATURE_MODULES`:
 * 6 tailored feature views + 11 routes sharing `ModuleViewComponent` (zero duplication).
 */
export const routes: Routes = [
  {
    path: '',
    component: ShellComponent,
    children: [{ path: '', redirectTo: 'overview', pathMatch: 'full' }, ...featureRoutes],
  },
];
