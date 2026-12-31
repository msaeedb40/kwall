import { ChangeDetectionStrategy, Component } from '@angular/core';
import { ModuleViewComponent } from '../../shared/components/module-view.component';

@Component({
  selector: 'kwall-security',
  standalone: true,
  imports: [ModuleViewComponent],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <kwall-module-view
      headingId="security-heading"
      title="Security Posture"
      endpoint="/api/v1/security"
    />
  `,
})
export class SecurityComponent {}
