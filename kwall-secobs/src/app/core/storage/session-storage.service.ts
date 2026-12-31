import { Injectable } from '@angular/core';

/**
 * Strictly allowlisted ephemeral, non-sensitive UI state keys.
 * Auth tokens, CSRF/XSRF tokens, secrets, and PII MUST NEVER be stored here.
 */
export type UiSessionKey = 'sidebar_collapsed' | 'time_range' | 'last_filter_preset';

const KEY_PREFIX = 'kwall:ui:';

@Injectable({ providedIn: 'root' })
export class SessionStorageService {
  get<T>(key: UiSessionKey): T | null {
    try {
      const raw = window.sessionStorage.getItem(`${KEY_PREFIX}${key}`);
      if (raw === null) {
        return null;
      }
      return JSON.parse(raw) as T;
    } catch {
      return null;
    }
  }

  set<T>(key: UiSessionKey, value: T): boolean {
    try {
      window.sessionStorage.setItem(`${KEY_PREFIX}${key}`, JSON.stringify(value));
      return true;
    } catch {
      return false;
    }
  }

  remove(key: UiSessionKey): void {
    try {
      window.sessionStorage.removeItem(`${KEY_PREFIX}${key}`);
    } catch {
      // Ignore storage errors in restricted/privacy contexts.
    }
  }

  /** Clear all kWALL ephemeral UI keys on logout or session expiry. */
  clearUiState(): void {
    try {
      const keysToRemove: string[] = [];
      for (let i = 0; i < window.sessionStorage.length; i += 1) {
        const k = window.sessionStorage.key(i);
        if (k !== null && k.startsWith(KEY_PREFIX)) {
          keysToRemove.push(k);
        }
      }
      for (const k of keysToRemove) {
        window.sessionStorage.removeItem(k);
      }
    } catch {
      // Ignore storage errors in restricted/privacy contexts.
    }
  }
}
