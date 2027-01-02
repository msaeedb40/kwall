import { Injectable } from '@angular/core';
import { Observable } from 'rxjs';
import { WsFrame, WsStreamPath } from '../../shared/models/api.models';

export interface WsStreamOptions {
  readonly host?: string;
  readonly maxReconnectAttempts?: number;
  readonly initialBackoffMs?: number;
  readonly maxBackoffMs?: number;
}

/**
 * Typed WebSocket client for `/ws/v1/*` streams exposed by `kwall-api`.
 * Supports exponential-backoff reconnection and clean teardown on unsubscribe.
 */
@Injectable({ providedIn: 'root' })
export class KwallWsService {
  connect(stream: WsStreamPath, host = window.location.host): WebSocket {
    const scheme = window.location.protocol === 'https:' ? 'wss' : 'ws';
    return new WebSocket(`${scheme}://${host}${stream}`);
  }

  stream<T = Record<string, unknown>>(
    path: WsStreamPath,
    options: WsStreamOptions = {}
  ): Observable<WsFrame<T>> {
    const host = options.host ?? window.location.host;
    const maxAttempts = options.maxReconnectAttempts ?? 5;
    const initialBackoffMs = options.initialBackoffMs ?? 1000;
    const maxBackoffMs = options.maxBackoffMs ?? 15000;

    return new Observable<WsFrame<T>>((subscriber) => {
      let socket: WebSocket | null = null;
      let reconnectTimer: ReturnType<typeof setTimeout> | null = null;
      let attempt = 0;
      let closedByCaller = false;

      const clearTimer = (): void => {
        if (reconnectTimer !== null) {
          clearTimeout(reconnectTimer);
          reconnectTimer = null;
        }
      };

      const scheduleReconnect = (): void => {
        if (closedByCaller || attempt >= maxAttempts) {
          if (!closedByCaller) {
            subscriber.complete();
          }
          return;
        }
        const delay = Math.min(initialBackoffMs * Math.pow(2, attempt), maxBackoffMs);
        attempt += 1;
        reconnectTimer = setTimeout(openSocket, delay);
      };

      const openSocket = (): void => {
        if (closedByCaller) {
          return;
        }
        socket = this.connect(path, host);

        socket.onopen = (): void => {
          attempt = 0;
        };

        socket.onmessage = (event: MessageEvent<unknown>): void => {
          if (typeof event.data !== 'string') {
            return;
          }
          try {
            const parsed: unknown = JSON.parse(event.data);
            if (isWsFrame<T>(parsed)) {
              subscriber.next(parsed);
            }
          } catch {
            // Ignore malformed JSON frames to keep stream resilient.
          }
        };

        socket.onerror = (): void => {
          socket?.close();
        };

        socket.onclose = (): void => {
          scheduleReconnect();
        };
      };

      openSocket();

      return (): void => {
        closedByCaller = true;
        clearTimer();
        socket?.close();
      };
    });
  }
}

function isWsFrame<T>(value: unknown): value is WsFrame<T> {
  return (
    typeof value === 'object' &&
    value !== null &&
    'stream' in value &&
    typeof value.stream === 'string' &&
    'event_id' in value &&
    typeof value.event_id === 'string' &&
    'timestamp_ns' in value &&
    typeof value.timestamp_ns === 'number' &&
    'payload' in value
  );
}
