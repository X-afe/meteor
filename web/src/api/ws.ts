// SPDX-License-Identifier: MPL-2.0

import type { ConnectionStatus, WSEventFrame } from '../types/meteor';
import { parseWSFrame } from './normalize';

export interface WebSocketLike {
  readonly readyState: number;
  onopen: ((ev: Event) => void) | null;
  onmessage: ((ev: MessageEvent) => void) | null;
  onerror: ((ev: Event) => void) | null;
  onclose: ((ev: CloseEvent) => void) | null;
  close(code?: number, reason?: string): void;
}

export type WebSocketFactory = (url: string) => WebSocketLike;

export interface MeteorWebSocketOptions {
  rangeId: string;
  token?: string | null;
  apiBase?: string;
  baseDelayMs?: number;
  maxDelayMs?: number;
  onFrame: (frame: WSEventFrame) => void;
  onStatusChange: (status: ConnectionStatus) => void;
  wsFactory?: WebSocketFactory;
}

export function computeBackoffDelay(
  attempt: number,
  baseDelayMs = 1000,
  maxDelayMs = 30000,
  jitterRatio = 0
): number {
  const safeAttempt = Math.max(0, attempt);
  const exp = Math.min(maxDelayMs, baseDelayMs * Math.pow(2, safeAttempt));
  const clampedJitter = Math.max(0, Math.min(1, jitterRatio));
  const spread = exp * 0.2 * clampedJitter;
  return Math.round(Math.min(maxDelayMs, exp + spread));
}

export function buildWebSocketUrl(
  rangeId: string,
  token?: string | null,
  apiBase?: string
): string {
  const params = new URLSearchParams();
  if (rangeId) {
    params.set('range_id', rangeId);
  }
  if (token && token.trim().length > 0) {
    params.set('token', token.trim());
  }

  const query = params.toString();
  const suffix = query ? `/ws/events?${query}` : '/ws/events';

  if (apiBase && /^https?:\/\//i.test(apiBase)) {
    const parsed = new URL(apiBase);
    const protocol = parsed.protocol === 'https:' ? 'wss:' : 'ws:';
    return `${protocol}//${parsed.host}${suffix}`;
  }

  if (typeof window !== 'undefined' && window.location) {
    const protocol = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
    return `${protocol}//${window.location.host}${suffix}`;
  }

  return `ws://127.0.0.1:8080${suffix}`;
}

export class MeteorWebSocketClient {
  private readonly options: MeteorWebSocketOptions;
  private readonly wsFactory: WebSocketFactory;
  private socket: WebSocketLike | null = null;
  private reconnectTimer: ReturnType<typeof setTimeout> | null = null;
  private attempt = 0;
  private stopped = false;
  private status: ConnectionStatus = 'OFFLINE';

  constructor(options: MeteorWebSocketOptions) {
    this.options = options;
    this.wsFactory = options.wsFactory ?? ((url) => new WebSocket(url));
  }

  getStatus(): ConnectionStatus {
    return this.status;
  }

  connect(): void {
    this.stopped = false;
    this.clearReconnectTimer();
    this.openSocket();
  }

  reconnectNow(): void {
    this.attempt = 0;
    this.teardownSocket();
    this.connect();
  }

  disconnect(): void {
    this.stopped = true;
    this.clearReconnectTimer();
    this.teardownSocket();
    this.setStatus('OFFLINE');
  }

  private setStatus(next: ConnectionStatus): void {
    if (this.status !== next) {
      this.status = next;
      this.options.onStatusChange(next);
    }
  }

  private clearReconnectTimer(): void {
    if (this.reconnectTimer !== null) {
      clearTimeout(this.reconnectTimer);
      this.reconnectTimer = null;
    }
  }

  private teardownSocket(): void {
    if (!this.socket) return;
    const sock = this.socket;
    this.socket = null;
    sock.onopen = null;
    sock.onmessage = null;
    sock.onerror = null;
    sock.onclose = null;
    try {
      sock.close(1000, 'client_disconnect');
    } catch {
      // Ignore close errors on already-closed sockets.
    }
  }

  private openSocket(): void {
    if (this.stopped) return;
    this.teardownSocket();

    const url = buildWebSocketUrl(
      this.options.rangeId,
      this.options.token,
      this.options.apiBase
    );

    if (this.attempt > 0) {
      this.setStatus('RECONNECTING');
    }

    let sock: WebSocketLike;
    try {
      sock = this.wsFactory(url);
    } catch {
      this.scheduleReconnect();
      return;
    }

    this.socket = sock;

    sock.onopen = () => {
      if (this.stopped || this.socket !== sock) return;
      this.attempt = 0;
      this.setStatus('CONNECTED');
    };

    sock.onmessage = (event: MessageEvent) => {
      if (this.stopped || this.socket !== sock) return;
      if (typeof event.data !== 'string') return;
      const frame = parseWSFrame(event.data);
      if (!frame) return;
      if (
        this.options.rangeId &&
        frame.range_id &&
        frame.range_id !== this.options.rangeId
      ) {
        return;
      }
      this.options.onFrame(frame);
    };

    sock.onerror = () => {
      // Close handler will trigger exponential backoff reconnect.
    };

    sock.onclose = () => {
      if (this.stopped || this.socket !== sock) return;
      this.socket = null;
      this.scheduleReconnect();
    };
  }

  private scheduleReconnect(): void {
    if (this.stopped) return;
    const delay = computeBackoffDelay(
      this.attempt,
      this.options.baseDelayMs ?? 1000,
      this.options.maxDelayMs ?? 30000,
      Math.random()
    );
    this.attempt += 1;
    this.setStatus('RECONNECTING');
    this.clearReconnectTimer();
    this.reconnectTimer = setTimeout(() => {
      this.reconnectTimer = null;
      this.openSocket();
    }, delay);
  }
}
