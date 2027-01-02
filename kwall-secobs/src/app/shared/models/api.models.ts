export type KwallRole = 'viewer' | 'analyst' | 'operator' | 'admin';

export type KwallPermission =
  | 'read_telemetry'
  | 'read_security_events'
  | 'manage_policies'
  | 'manage_incidents'
  | 'execute_response'
  | 'manage_cluster';

export interface ModuleResponse {
  readonly module: string;
  readonly status: string;
  readonly api_version: number;
}

export interface HealthResponse {
  readonly service: string;
  readonly healthy: boolean;
}

export interface ResourceItem {
  readonly id: string;
  readonly module: string;
  readonly name: string;
  readonly enabled: boolean;
  readonly version: number;
}

export interface CreateResourceRequest {
  readonly name: string;
  readonly enabled?: boolean;
}

export interface UpdateResourceRequest {
  readonly name?: string;
  readonly enabled?: boolean;
}

export interface WsFrame<T = Record<string, unknown>> {
  readonly stream: string;
  readonly event_id: string;
  readonly timestamp_ns: number;
  readonly payload: T;
}

export type RestModulePath =
  | '/api/v1/dashboard'
  | '/api/v1/security'
  | '/api/v1/network'
  | '/api/v1/firewall'
  | '/api/v1/threats'
  | '/api/v1/runtime'
  | '/api/v1/flows'
  | '/api/v1/observability'
  | '/api/v1/metrics'
  | '/api/v1/logs'
  | '/api/v1/events'
  | '/api/v1/kubernetes'
  | '/api/v1/xdr'
  | '/api/v1/incidents'
  | '/api/v1/threat-intel'
  | '/api/v1/soar';

export type WsStreamPath =
  | '/ws/v1/security'
  | '/ws/v1/network'
  | '/ws/v1/flows'
  | '/ws/v1/metrics'
  | '/ws/v1/logs'
  | '/ws/v1/events'
  | '/ws/v1/threats'
  | '/ws/v1/xdr'
  | '/ws/v1/agents';
