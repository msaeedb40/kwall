import { Directive, TemplateRef, ViewContainerRef, effect, inject, input } from '@angular/core';
import { AuthStateService } from '../../core/auth/auth-state.service';
import { RbacService } from '../../core/auth/rbac.service';
import { KwallPermission } from '../models/api.models';

/** Structural RBAC-only directive (no ABAC). Avoids recreating views when state is unchanged. */
@Directive({
  selector: '[kwallHasPermission]',
  standalone: true,
})
export class HasPermissionDirective {
  private readonly tpl = inject(TemplateRef<unknown>);
  private readonly vcr = inject(ViewContainerRef);
  private readonly auth = inject(AuthStateService);
  private readonly rbac = inject(RbacService);

  readonly kwallHasPermission = input.required<KwallPermission>();
  private rendered = false;

  constructor() {
    effect(() => {
      const role = this.auth.role();
      const allowed = role !== null && this.rbac.allows(role, this.kwallHasPermission());
      if (allowed && !this.rendered) {
        this.vcr.createEmbeddedView(this.tpl);
        this.rendered = true;
      } else if (!allowed && this.rendered) {
        this.vcr.clear();
        this.rendered = false;
      }
    });
  }
}
