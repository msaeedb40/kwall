import { Injectable } from '@angular/core';
import { KwallPermission, KwallRole } from '../../shared/models/api.models';

const ROLE_PERMISSIONS: Readonly<Record<KwallRole, ReadonlyArray<KwallPermission>>> = {
  viewer: ['read_telemetry'],
  analyst: ['read_telemetry', 'read_security_events', 'manage_incidents'],
  operator: [
    'read_telemetry',
    'read_security_events',
    'manage_policies',
    'manage_incidents',
    'execute_response',
  ],
  admin: [
    'read_telemetry',
    'read_security_events',
    'manage_policies',
    'manage_incidents',
    'execute_response',
    'manage_cluster',
  ],
};

/** RBAC-only authorization helper (ABAC intentionally excluded). */
@Injectable({ providedIn: 'root' })
export class RbacService {
  allows(role: KwallRole, permission: KwallPermission): boolean {
    return ROLE_PERMISSIONS[role].includes(permission);
  }
}
