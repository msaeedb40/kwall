import { InjectionToken } from '@angular/core';

export interface AppConfig {
  readonly apiBaseUrl: string;
  readonly wsBaseUrl: string;
  readonly defaultTimeoutMs: number;
  readonly exportTimeoutMs: number;
  readonly xsrfCookieName: string;
  readonly xsrfHeaderName: string;
}

export const DEFAULT_APP_CONFIG: AppConfig = {
  apiBaseUrl: '',
  wsBaseUrl: '',
  defaultTimeoutMs: 10_000,
  exportTimeoutMs: 30_000,
  xsrfCookieName: 'XSRF-TOKEN',
  xsrfHeaderName: 'X-XSRF-TOKEN',
};

export const APP_CONFIG = new InjectionToken<AppConfig>('KWALL_APP_CONFIG', {
  providedIn: 'root',
  factory: () => DEFAULT_APP_CONFIG,
});
