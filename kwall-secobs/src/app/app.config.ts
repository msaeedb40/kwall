import { ApplicationConfig } from '@angular/core';
import {
  provideHttpClient,
  withInterceptors,
  withXsrfConfiguration,
} from '@angular/common/http';
import { provideRouter, withComponentInputBinding } from '@angular/router';
import { routes } from './app.routes';
import { APP_CONFIG, DEFAULT_APP_CONFIG } from './core/config/app-config';
import {
  retryInterceptor,
  roleInterceptor,
  timeoutInterceptor,
  traceIdInterceptor,
  xsrfInterceptor,
} from './core/interceptors/http.interceptors';

export const appConfig: ApplicationConfig = {
  providers: [
    provideRouter(routes, withComponentInputBinding()),
    { provide: APP_CONFIG, useValue: DEFAULT_APP_CONFIG },
    provideHttpClient(
      withXsrfConfiguration({
        cookieName: DEFAULT_APP_CONFIG.xsrfCookieName,
        headerName: DEFAULT_APP_CONFIG.xsrfHeaderName,
      }),
      withInterceptors([
        traceIdInterceptor,
        roleInterceptor,
        xsrfInterceptor,
        timeoutInterceptor,
        retryInterceptor,
      ])
    ),
  ],
};
