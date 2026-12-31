import { Routes } from '@angular/router';

export interface FeatureRouteMeta {
  readonly path: string;
  readonly title: string;
}

export const FEATURE_MODULES: ReadonlyArray<FeatureRouteMeta> = [
  { path: 'overview', title: 'Security Overview' },
  { path: 'security', title: 'Security Posture' },
  { path: 'network', title: 'Network Observability' },
  { path: 'firewall', title: 'Firewall Management' },
  { path: 'threats', title: 'Threat Monitoring' },
  { path: 'runtime', title: 'Runtime Security' },
  { path: 'flows', title: 'Flow Analytics' },
  { path: 'observability', title: 'eBPF Observability' },
  { path: 'metrics', title: 'Metrics & Performance' },
  { path: 'logs', title: 'Log Management' },
  { path: 'events', title: 'Unified Events' },
  { path: 'kubernetes', title: 'Kubernetes Security' },
  { path: 'xdr', title: 'XDR' },
  { path: 'incidents', title: 'Incident Management' },
  { path: 'threat-intelligence', title: 'Threat Intelligence' },
  { path: 'soar', title: 'SOAR' },
  { path: 'administration', title: 'Administration' },
];

export const routes: Routes = [
  { path: '', redirectTo: 'overview', pathMatch: 'full' },
];
