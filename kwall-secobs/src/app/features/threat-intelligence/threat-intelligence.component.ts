import { ChangeDetectionStrategy, Component } from '@angular/core';
import { ModuleViewComponent } from '../../shared/components/module-view.component';

@Component({
  selector: 'kwall-threat-intelligence',
  standalone: true,
  imports: [ModuleViewComponent],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <kwall-module-view
      headingId="threat-intelligence-heading"
      title="Threat Intelligence"
      endpoint="/api/v1/threat-intel"
    />
  `,
})
export class ThreatIntelligenceComponent {}
