import { inject } from '@angular/core';
import { CanActivateFn, Router } from '@angular/router';
import { KwallPermission } from '../../shared/models/api.models';
import { AuthStateService } from '../auth/auth-state.service';
import { RbacService } from '../auth/rbac.service';

export const authGuard: CanActivateFn = () => {
  const auth = inject(AuthStateService);
  const router = inject(Router);
  return auth.isAuthenticated() ? true : router.createUrlTree(['/']);
};

/** RBAC-only route guard (ABAC intentionally excluded). */
export function rbacGuard(permission: KwallPermission): CanActivateFn {
  return () => {
    const auth = inject(AuthStateService);
    const rbac = inject(RbacService);
    const router = inject(Router);
    const role = auth.role();
    if (role !== null && rbac.allows(role, permission)) {
      return true;
    }
    return router.createUrlTree(['/']);
  };
}
