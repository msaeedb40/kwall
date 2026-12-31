import { ChangeDetectionStrategy, Component } from '@angular/core';
import { ModuleViewComponent } from '../../shared/components/module-view.component';

@Component({
  selector: 'kwall-metrics',
  standalone: true,
  imports: [ModuleViewComponent],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <kwall-module-view
      headingId="metrics-heading"
      title="Metrics & Performance"
      endpoint="/api/v1/metrics"
    />
  `,
})
export class MetricsComponent {}
