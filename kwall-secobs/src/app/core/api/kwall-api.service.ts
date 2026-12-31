import { HttpClient, HttpContext } from '@angular/common/http';
import { Injectable, inject } from '@angular/core';
import { Observable } from 'rxjs';
import {
  HealthResponse,
  ModuleResponse,
  RestModulePath,
} from '../../shared/models/api.models';
import { APP_CONFIG } from '../config/app-config';
import { REQUEST_TIMEOUT_MS } from '../interceptors/http.interceptors';

@Injectable({ providedIn: 'root' })
export class KwallApiService {
  private readonly http = inject(HttpClient);
  private readonly config = inject(APP_CONFIG);

  getHealth(): Observable<HealthResponse> {
    return this.http.get<HealthResponse>(`${this.config.apiBaseUrl}/healthz`, {
      withCredentials: true,
    });
  }

  getModule(path: RestModulePath, timeoutMs?: number): Observable<ModuleResponse> {
    const context =
      timeoutMs === undefined
        ? new HttpContext()
        : new HttpContext().set(REQUEST_TIMEOUT_MS, timeoutMs);
    return this.http.get<ModuleResponse>(`${this.config.apiBaseUrl}${path}`, {
      withCredentials: true,
      context,
    });
  }
}
