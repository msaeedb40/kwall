import { RestModulePath } from '../../shared/models/api.models';

export interface FeatureModuleMeta {
  readonly path: string;
  readonly title: string;
  readonly endpoint: RestModulePath;
}

/** Single source of truth driving navigation, routes, and feature endpoints (zero duplication). */
export const FEATURE_MODULES: ReadonlyArray<FeatureModuleMeta> = [
  { path: 'overview', title: 'Security Overview', endpoint: '/api/v1/dashboard' },
  { path: 'security', title: 'Security Posture', endpoint: '/api/v1/security' },
  { path: 'network', title: 'Network Observability', endpoint: '/api/v1/network' },
  { path: 'firewall', title: 'Firewall Management', endpoint: '/api/v1/firewall' },
  { path: 'threats', title: 'Threat Monitoring', endpoint: '/api/v1/threats' },
  { path: 'runtime', title: 'Runtime Security', endpoint: '/api/v1/runtime' },
  { path: 'flows', title: 'Flow Analytics', endpoint: '/api/v1/flows' },
  { path: 'observability', title: 'eBPF Observability', endpoint: '/api/v1/observability' },
  { path: 'metrics', title: 'Metrics & Performance', endpoint: '/api/v1/metrics' },
  { path: 'logs', title: 'Log Management', endpoint: '/api/v1/logs' },
  { path: 'events', title: 'Unified Events', endpoint: '/api/v1/events' },
  { path: 'kubernetes', title: 'Kubernetes Security', endpoint: '/api/v1/kubernetes' },
  { path: 'xdr', title: 'XDR', endpoint: '/api/v1/xdr' },
  { path: 'incidents', title: 'Incident Management', endpoint: '/api/v1/incidents' },
  { path: 'threat-intelligence', title: 'Threat Intelligence', endpoint: '/api/v1/threat-intel' },
  { path: 'soar', title: 'SOAR', endpoint: '/api/v1/soar' },
  { path: 'administration', title: 'Administration', endpoint: '/api/v1/dashboard' },
];
