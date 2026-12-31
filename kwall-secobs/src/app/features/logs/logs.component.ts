import { ChangeDetectionStrategy, Component } from '@angular/core';
import { ModuleViewComponent } from '../../shared/components/module-view.component';

@Component({
  selector: 'kwall-logs',
  standalone: true,
  imports: [ModuleViewComponent],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <kwall-module-view
      headingId="logs-heading"
      title="Log Management"
      endpoint="/api/v1/logs"
    />
  `,
})
export class LogsComponent {}
