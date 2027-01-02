import { ChangeDetectionStrategy, Component } from '@angular/core';
import { CrudPanelComponent } from '../../shared/components/crud-panel.component';

@Component({
  selector: 'kwall-firewall',
  standalone: true,
  imports: [CrudPanelComponent],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <section aria-labelledby="firewall-heading" class="kwall-container space-y-6">
      <header>
        <h1 id="firewall-heading" class="text-2xl font-semibold">Firewall Management</h1>
        <p class="mt-1 text-xs text-kwall-muted">
          Fast-path XDP/TC firewall rules and policy management.
        </p>
      </header>

      <kwall-crud-panel endpoint="/api/v1/firewall" itemLabel="Firewall Rule" />
    </section>
  `,
})
export class FirewallComponent {}
