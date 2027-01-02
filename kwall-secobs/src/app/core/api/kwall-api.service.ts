import { HttpClient, HttpContext } from '@angular/common/http';
import { Injectable, inject } from '@angular/core';
import { Observable } from 'rxjs';
import {
  CreateResourceRequest,
  HealthResponse,
  ModuleResponse,
  ResourceItem,
  RestModulePath,
  UpdateResourceRequest,
} from '../../shared/models/api.models';
import { APP_CONFIG } from '../config/app-config';
import { REQUEST_TIMEOUT_MS } from '../interceptors/http.interceptors';

/**
 * Centralized API client for `kwall-api` (`/api/v1/*`).
 * Provides module health checks and generic typed CRUD operations with
 * `withCredentials: true`, XSRF header attachment (via `xsrfInterceptor`),
 * and per-request timeout overrides.
 */
@Injectable({ providedIn: 'root' })
export class KwallApiService {
  private readonly http = inject(HttpClient);
  private readonly config = inject(APP_CONFIG);

  private buildContext(timeoutMs?: number): HttpContext {
    return timeoutMs === undefined
      ? new HttpContext()
      : new HttpContext().set(REQUEST_TIMEOUT_MS, timeoutMs);
  }

  getHealth(timeoutMs?: number): Observable<HealthResponse> {
    return this.http.get<HealthResponse>(`${this.config.apiBaseUrl}/healthz`, {
      withCredentials: true,
      context: this.buildContext(timeoutMs),
    });
  }

  getModule(path: RestModulePath, timeoutMs?: number): Observable<ModuleResponse> {
    return this.http.get<ModuleResponse>(`${this.config.apiBaseUrl}${path}`, {
      withCredentials: true,
      context: this.buildContext(timeoutMs),
    });
  }

  list(path: RestModulePath, timeoutMs?: number): Observable<ReadonlyArray<ResourceItem>> {
    return this.http.get<ReadonlyArray<ResourceItem>>(`${this.config.apiBaseUrl}${path}/items`, {
      withCredentials: true,
      context: this.buildContext(timeoutMs),
    });
  }

  getById(path: RestModulePath, id: string, timeoutMs?: number): Observable<ResourceItem> {
    return this.http.get<ResourceItem>(
      `${this.config.apiBaseUrl}${path}/items/${encodeURIComponent(id)}`,
      { withCredentials: true, context: this.buildContext(timeoutMs) }
    );
  }

  create(
    path: RestModulePath,
    payload: CreateResourceRequest,
    timeoutMs?: number
  ): Observable<ResourceItem> {
    return this.http.post<ResourceItem>(`${this.config.apiBaseUrl}${path}/items`, payload, {
      withCredentials: true,
      context: this.buildContext(timeoutMs),
    });
  }

  update(
    path: RestModulePath,
    id: string,
    payload: UpdateResourceRequest,
    timeoutMs?: number
  ): Observable<ResourceItem> {
    return this.http.put<ResourceItem>(
      `${this.config.apiBaseUrl}${path}/items/${encodeURIComponent(id)}`,
      payload,
      { withCredentials: true, context: this.buildContext(timeoutMs) }
    );
  }

  delete(path: RestModulePath, id: string, timeoutMs?: number): Observable<void> {
    return this.http.delete<void>(
      `${this.config.apiBaseUrl}${path}/items/${encodeURIComponent(id)}`,
      { withCredentials: true, context: this.buildContext(timeoutMs) }
    );
  }
}
