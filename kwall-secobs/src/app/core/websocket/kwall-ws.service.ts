import { Injectable } from '@angular/core';
import { WsStreamPath } from '../../shared/models/api.models';

@Injectable({ providedIn: 'root' })
export class KwallWsService {
  connect(stream: WsStreamPath, host = window.location.host): WebSocket {
    const scheme = window.location.protocol === 'https:' ? 'wss' : 'ws';
    return new WebSocket(`${scheme}://${host}${stream}`);
  }
}
