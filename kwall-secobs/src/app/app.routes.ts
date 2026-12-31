import { Routes } from '@angular/router';
import { FEATURE_MODULES } from './core/config/feature-modules.config';
import { ShellComponent } from './layouts/shell/shell.component';

/**
 * Data-driven lazy routes generated from a single source of truth (`FEATURE_MODULES`).
 * Eliminates 17 duplicate route entries and ensures navigation stays in sync.
 */
export const routes: Routes = [
  {
    path: '',
    component: ShellComponent,
    children: [
      { path: '', redirectTo: 'overview', pathMatch: 'full' },
      ...FEATURE_MODULES.map((meta) => ({
        path: meta.path,
        data: {
          headingId: `${meta.path}-heading`,
          title: meta.title,
          endpoint: meta.endpoint,
        },
        loadComponent: () =>
          import('./shared/components/module-view.component').then((m) => m.ModuleViewComponent),
      })),
    ],
  },
];
