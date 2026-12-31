import { ChangeDetectionStrategy, Component } from '@angular/core';
import { ModuleViewComponent } from '../../shared/components/module-view.component';

@Component({
  selector: 'kwall-observability',
  standalone: true,
  imports: [ModuleViewComponent],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <kwall-module-view
      headingId="observability-heading"
      title="eBPF Observability"
      endpoint="/api/v1/observability"
    />
  `,
})
export class ObservabilityComponent {}
