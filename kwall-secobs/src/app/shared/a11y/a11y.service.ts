import { Injectable, signal } from '@angular/core';

export interface Announcement {
  readonly message: string;
  readonly politeness: 'polite' | 'assertive';
}

/** Accessible live-region announcer for critical alerts and async updates. */
@Injectable({ providedIn: 'root' })
export class LiveAnnouncerService {
  private readonly current = signal<Announcement | null>(null);
  readonly announcement = this.current.asReadonly();

  announce(message: string, politeness: 'polite' | 'assertive' = 'polite'): void {
    this.current.set({ message, politeness });
  }
}

/** Reactive helper honoring the user's `prefers-reduced-motion` setting. */
export function prefersReducedMotion(): boolean {
  if (typeof window === 'undefined' || typeof window.matchMedia !== 'function') {
    return false;
  }
  return window.matchMedia('(prefers-reduced-motion: reduce)').matches;
}
