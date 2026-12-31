import { ChangeDetectionStrategy, Component } from '@angular/core';
import { ModuleViewComponent } from '../../shared/components/module-view.component';

@Component({
  selector: 'kwall-runtime',
  standalone: true,
  imports: [ModuleViewComponent],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <kwall-module-view
      headingId="runtime-heading"
      title="Runtime Security"
      endpoint="/api/v1/runtime"
    />
  `,
})
export class RuntimeComponent {}
