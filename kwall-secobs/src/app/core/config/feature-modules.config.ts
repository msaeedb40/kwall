import { RestModulePath } from '../../shared/models/api.models';

export type NavGroupId =
  | 'Command'
  | 'Network Security'
  | 'Runtime & eBPF'
  | 'Observability'
  | 'XDR & Response'
  | 'Platform';

export interface FeatureModuleMeta {
  readonly path: string;
  readonly title: string;
  readonly endpoint: RestModulePath;
  readonly group: NavGroupId;
  readonly shortCode: string;
  readonly keywords: ReadonlyArray<string>;
}

export interface NavGroup {
  readonly label: NavGroupId;
  readonly items: ReadonlyArray<FeatureModuleMeta>;
}

const NAV_GROUP_ORDER: ReadonlyArray<NavGroupId> = [
  'Command',
  'Network Security',
  'Runtime & eBPF',
  'Observability',
  'XDR & Response',
  'Platform',
];

/** Single source of truth driving grouped navigation, command palette, routes, and endpoints. */
export const FEATURE_MODULES: ReadonlyArray<FeatureModuleMeta> = [
  {
    path: 'overview',
    title: 'Security Overview',
    endpoint: '/api/v1/dashboard',
    group: 'Command',
    shortCode: 'OV',
    keywords: ['dashboard', 'home', 'posture', 'summary', 'events'],
  },
  {
    path: 'security',
    title: 'Security Posture',
    endpoint: '/api/v1/security',
    group: 'Command',
    shortCode: 'SP',
    keywords: ['policy', 'audit', 'enforce', 'compliance'],
  },
  {
    path: 'network',
    title: 'Network Observability',
    endpoint: '/api/v1/network',
    group: 'Network Security',
    shortCode: 'NW',
    keywords: ['xdp', 'tc', 'packets', 'ddos', 'dns'],
  },
  {
    path: 'firewall',
    title: 'Firewall Management',
    endpoint: '/api/v1/firewall',
    group: 'Network Security',
    shortCode: 'FW',
    keywords: ['rules', 'block', 'egress', 'ingress', 'cidr'],
  },
  {
    path: 'flows',
    title: 'Flow Analytics',
    endpoint: '/api/v1/flows',
    group: 'Network Security',
    shortCode: 'FL',
    keywords: ['connections', 'tcp', 'udp', 'bytes', 'topology'],
  },
  {
    path: 'runtime',
    title: 'Runtime Security',
    endpoint: '/api/v1/runtime',
    group: 'Runtime & eBPF',
    shortCode: 'RT',
    keywords: ['process', 'syscall', 'fim', 'identity', 'lsm'],
  },
  {
    path: 'kubernetes',
    title: 'Kubernetes Security',
    endpoint: '/api/v1/kubernetes',
    group: 'Runtime & eBPF',
    shortCode: 'K8',
    keywords: ['pods', 'namespace', 'crd', 'operator', 'cluster'],
  },
  {
    path: 'observability',
    title: 'eBPF Observability',
    endpoint: '/api/v1/observability',
    group: 'Observability',
    shortCode: 'OB',
    keywords: ['tracing', 'profiling', 'otel', 'kernel', 'maps'],
  },
  {
    path: 'metrics',
    title: 'Metrics & Performance',
    endpoint: '/api/v1/metrics',
    group: 'Observability',
    shortCode: 'MT',
    keywords: ['p95', 'p99', 'latency', 'prometheus', 'golden'],
  },
  {
    path: 'logs',
    title: 'Log Management',
    endpoint: '/api/v1/logs',
    group: 'Observability',
    shortCode: 'LG',
    keywords: ['audit', 'kernel', 'structured', 'search'],
  },
  {
    path: 'events',
    title: 'Unified Events',
    endpoint: '/api/v1/events',
    group: 'Observability',
    shortCode: 'EV',
    keywords: ['stream', 'ringbuf', 'websocket', 'unified'],
  },
  {
    path: 'threats',
    title: 'Threat Monitoring',
    endpoint: '/api/v1/threats',
    group: 'XDR & Response',
    shortCode: 'TH',
    keywords: ['ids', 'ips', 'alerts', 'behavior', 'anomaly'],
  },
  {
    path: 'threat-intelligence',
    title: 'Threat Intelligence',
    endpoint: '/api/v1/threat-intel',
    group: 'XDR & Response',
    shortCode: 'TI',
    keywords: ['ioc', 'mitre', 'attack', 'feeds', 'reputation'],
  },
  {
    path: 'xdr',
    title: 'XDR',
    endpoint: '/api/v1/xdr',
    group: 'XDR & Response',
    shortCode: 'XD',
    keywords: ['correlation', 'detection', 'investigation'],
  },
  {
    path: 'incidents',
    title: 'Incident Management',
    endpoint: '/api/v1/incidents',
    group: 'XDR & Response',
    shortCode: 'IN',
    keywords: ['triage', 'containment', 'response', 'cases'],
  },
  {
    path: 'soar',
    title: 'SOAR',
    endpoint: '/api/v1/soar',
    group: 'XDR & Response',
    shortCode: 'SR',
    keywords: ['playbooks', 'automation', 'dry-run'],
  },
  {
    path: 'administration',
    title: 'Administration',
    endpoint: '/api/v1/dashboard',
    group: 'Platform',
    shortCode: 'AD',
    keywords: ['rbac', 'roles', 'config', 'settings', 'users'],
  },
];

export const NAV_GROUPS: ReadonlyArray<NavGroup> = NAV_GROUP_ORDER.map((label) => ({
  label,
  items: FEATURE_MODULES.filter((mod) => mod.group === label),
})).filter((group) => group.items.length > 0);
