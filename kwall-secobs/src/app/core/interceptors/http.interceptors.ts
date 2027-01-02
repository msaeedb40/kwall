import {
  HttpContextToken,
  HttpErrorResponse,
  HttpInterceptorFn,
} from '@angular/common/http';
import { inject } from '@angular/core';
import { TimeoutError, catchError, retry, throwError, timeout, timer } from 'rxjs';
import { AuthStateService } from '../auth/auth-state.service';
import { APP_CONFIG } from '../config/app-config';

const MUTATING_METHODS: ReadonlySet<string> = new Set([
  'POST',
  'PUT',
  'PATCH',
  'DELETE',
]);

/** Per-request HTTP timeout override (milliseconds). */
export const REQUEST_TIMEOUT_MS = new HttpContextToken<number | null>(() => null);

/** Opt out of automatic GET retry when a caller manages retries explicitly. */
export const SKIP_RETRY = new HttpContextToken<boolean>(() => false);

function readCookie(name: string): string | null {
  const escaped = name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const match = document.cookie.match(new RegExp(`(?:^|; )${escaped}=([^;]*)`));
  return match ? decodeURIComponent(match[1]) : null;
}

function isSameOrigin(url: string): boolean {
  if (url.startsWith('/')) {
    return true;
  }
  try {
    return new URL(url, window.location.origin).origin === window.location.origin;
  } catch {
    return false;
  }
}

/** Attach XSRF header only on same-origin mutating requests to trusted endpoints. */
export const xsrfInterceptor: HttpInterceptorFn = (req, next) => {
  const config = inject(APP_CONFIG);
  if (!MUTATING_METHODS.has(req.method.toUpperCase()) || !isSameOrigin(req.url)) {
    return next(req);
  }
  const token = readCookie(config.xsrfCookieName);
  if (token === null || req.headers.has(config.xsrfHeaderName)) {
    return next(req.clone({ withCredentials: true }));
  }
  return next(
    req.clone({
      withCredentials: true,
      setHeaders: { [config.xsrfHeaderName]: token },
    })
  );
};

/** Attach RBAC `X-Kwall-Role` header from active auth state (fails closed to `viewer`). */
export const roleInterceptor: HttpInterceptorFn = (req, next) => {
  const auth = inject(AuthStateService);
  const role = auth.role() ?? 'viewer';
  if (req.headers.has('X-Kwall-Role')) {
    return next(req);
  }
  return next(req.clone({ setHeaders: { 'X-Kwall-Role': role } }));
};

/** Attach a correlation trace ID header for end-to-end request observability. */
export const traceIdInterceptor: HttpInterceptorFn = (req, next) => {
  const id =
    typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function'
      ? crypto.randomUUID()
      : `${Date.now()}-${Math.floor(Math.random() * 1_000_000)}`;
  return next(req.clone({ setHeaders: { 'X-Request-Id': id } }));
};

/** Enforce bounded HTTP timeouts (global default or per-request override). */
export const timeoutInterceptor: HttpInterceptorFn = (req, next) => {
  const config = inject(APP_CONFIG);
  const ms = req.context.get(REQUEST_TIMEOUT_MS) ?? config.defaultTimeoutMs;
  return next(req).pipe(
    timeout(ms),
    catchError((err: unknown) => {
      if (err instanceof TimeoutError) {
        return throwError(
          () =>
            new HttpErrorResponse({
              status: 408,
              statusText: 'Request Timeout',
              url: req.url,
              error: { message: `Request exceeded ${ms}ms timeout` },
            })
        );
      }
      return throwError(() => err);
    })
  );
};

/** Retry idempotent GET requests only (never retry mutations or timeouts). */
export const retryInterceptor: HttpInterceptorFn = (req, next) => {
  if (req.method.toUpperCase() !== 'GET' || req.context.get(SKIP_RETRY)) {
    return next(req);
  }
  return next(req).pipe(
    retry({
      count: 2,
      delay: (err: unknown, retryCount: number) => {
        if (err instanceof HttpErrorResponse && (err.status === 408 || (err.status >= 400 && err.status < 500))) {
          return throwError(() => err);
        }
        return timer(250 * retryCount);
      },
    })
  );
};
