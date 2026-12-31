import { Injectable } from '@angular/core';
import { HttpClient } from '@angular/common/http';
import { Observable } from 'rxjs';
import {
  HealthResponse,
  ModuleResponse,
  RestModulePath,
} from '../../shared/models/api.models';

@Injectable({ providedIn: 'root' })
export class KwallApiService {
  private readonly baseUrl = '';

  constructor(private readonly http: HttpClient) {}

  getHealth(): Observable<HealthResponse> {
    return this.http.get<HealthResponse>(`${this.baseUrl}/healthz`);
  }

  getModule(path: RestModulePath): Observable<ModuleResponse> {
    return this.http.get<ModuleResponse>(`${this.baseUrl}${path}`);
  }
}
