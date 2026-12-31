import { Component } from '@angular/core';
import { bootstrapApplication } from '@angular/platform-browser';
import { RouterOutlet } from '@angular/router';
import { appConfig } from './app/app.config';

@Component({
  selector: 'kwall-root',
  standalone: true,
  imports: [RouterOutlet],
  template: `<main><h1>kWALL SecObs</h1><router-outlet /></main>`,
})
export class AppComponent {}

bootstrapApplication(AppComponent, appConfig).catch((err: unknown) => {
  console.error(err);
});
