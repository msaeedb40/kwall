import { ChangeDetectionStrategy, Component } from '@angular/core';
import { ModuleViewComponent } from '../../shared/components/module-view.component';

@Component({
  selector: 'kwall-kubernetes',
  standalone: true,
  imports: [ModuleViewComponent],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <kwall-module-view
      headingId="kubernetes-heading"
      title="Kubernetes Security"
      endpoint="/api/v1/kubernetes"
    />
  `,
})
export class KubernetesComponent {}
