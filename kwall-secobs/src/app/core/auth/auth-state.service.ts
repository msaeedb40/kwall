import { Injectable, computed, inject, signal } from '@angular/core';
import { KwallRole } from '../../shared/models/api.models';
import { SessionStorageService } from '../storage/session-storage.service';

export interface AuthUser {
  readonly subject: string;
  readonly displayName: string;
  readonly role: KwallRole;
}

@Injectable({ providedIn: 'root' })
export class AuthStateService {
  private readonly sessionStorage = inject(SessionStorageService);
  private readonly userSignal = signal<AuthUser | null>(null);

  readonly currentUser = this.userSignal.asReadonly();
  readonly isAuthenticated = computed(() => this.userSignal() !== null);
  readonly role = computed<KwallRole | null>(() => this.userSignal()?.role ?? null);

  setUser(user: AuthUser | null): void {
    this.userSignal.set(user);
  }

  logout(): void {
    this.userSignal.set(null);
    this.sessionStorage.clearUiState();
  }
}
