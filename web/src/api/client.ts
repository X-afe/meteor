// SPDX-License-Identifier: MPL-2.0

import type {
  AuthUser,
  C2ControlRequest,
  C2ControlResponse,
  ContainRequest,
  ExecutionLogEntry,
  HealthResponse,
  MTTDResponse,
  RangeDetailResponse,
  RangeSummary,
  TopologyResponse,
  TriageOrContainResponse,
  TriageRequest,
} from '../types/meteor';
import {
  normalizeAuthUser,
  normalizeHealth,
  normalizeLogEntry,
  normalizeMTTDRecord,
  normalizeRangeDetail,
  normalizeRangeSummary,
  normalizeScorecard,
  normalizeTopologyResponse,
} from './normalize';

export class ApiError extends Error {
  readonly status: number;
  readonly code?: string;

  constructor(message: string, status: number, code?: string) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.code = code;
  }
}

export interface MeteorApiClientOptions {
  baseUrl?: string;
  token?: string | null;
  fetchImpl?: typeof fetch;
}

export function resolveApiBase(override?: string): string {
  const raw = override ?? import.meta.env?.VITE_API_BASE ?? '/api/v1';
  const trimmed = raw.trim();
  if (!trimmed) return '/api/v1';
  return trimmed.endsWith('/') ? trimmed.slice(0, -1) : trimmed;
}

export class MeteorApiClient {
  private readonly baseUrl: string;
  private token: string | null;
  private readonly fetchImpl: typeof fetch;

  constructor(options: MeteorApiClientOptions = {}) {
    this.baseUrl = resolveApiBase(options.baseUrl);
    this.token = options.token ?? null;
    this.fetchImpl = options.fetchImpl ?? ((input, init) => globalThis.fetch(input, init));
  }

  setToken(token: string | null): void {
    this.token = token && token.trim().length > 0 ? token.trim() : null;
  }

  getToken(): string | null {
    return this.token;
  }

  getBaseUrl(): string {
    return this.baseUrl;
  }

  private async request<T>(
    path: string,
    init: RequestInit = {},
    skipAuth = false
  ): Promise<T> {
    const headers = new Headers(init.headers);
    headers.set('Accept', 'application/json');
    if (init.body !== undefined && !headers.has('Content-Type')) {
      headers.set('Content-Type', 'application/json');
    }
    if (!skipAuth && this.token) {
      headers.set('Authorization', `Bearer ${this.token}`);
    }

    const url = `${this.baseUrl}${path.startsWith('/') ? path : `/${path}`}`;
    let response: Response;
    try {
      response = await this.fetchImpl(url, { ...init, headers });
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Network request failed';
      throw new ApiError(`API unreachable: ${msg}`, 0, 'NETWORK_ERROR');
    }

    const contentType = response.headers.get('content-type') ?? '';
    let body: unknown = null;
    if (contentType.includes('application/json')) {
      try {
        body = await response.json();
      } catch {
        body = null;
      }
    } else {
      const text = await response.text();
      if (text) {
        try {
          body = JSON.parse(text);
        } catch {
          body = { error: text };
        }
      }
    }

    if (!response.ok) {
      const errObj =
        body && typeof body === 'object' ? (body as Record<string, unknown>) : {};
      const detail =
        (typeof errObj.error === 'string' && errObj.error) ||
        (typeof errObj.message === 'string' && errObj.message) ||
        `HTTP ${response.status} ${response.statusText}`.trim();
      const code = typeof errObj.code === 'string' ? errObj.code : undefined;
      throw new ApiError(detail, response.status, code);
    }

    return body as T;
  }

  async getHealth(): Promise<HealthResponse> {
    const raw = await this.request<unknown>('/health', { method: 'GET' }, true);
    return normalizeHealth(raw);
  }

  async getMe(): Promise<AuthUser> {
    const raw = await this.request<unknown>('/auth/me', { method: 'GET' });
    return normalizeAuthUser(raw);
  }

  async listRanges(): Promise<RangeSummary[]> {
    const raw = await this.request<{ ranges?: unknown[] }>('/ranges', { method: 'GET' });
    const list = Array.isArray(raw?.ranges) ? raw.ranges : [];
    return list.map(normalizeRangeSummary);
  }

  async getRangeDetail(rangeId: string, signal?: AbortSignal): Promise<RangeDetailResponse> {
    const encoded = encodeURIComponent(rangeId);
    const raw = await this.request<unknown>(`/ranges/${encoded}`, { method: 'GET', signal });
    return normalizeRangeDetail(raw);
  }

  async getTopology(rangeId: string): Promise<TopologyResponse> {
    const encoded = encodeURIComponent(rangeId);
    const raw = await this.request<unknown>(`/ranges/${encoded}/topology`, { method: 'GET' });
    return normalizeTopologyResponse(raw);
  }

  async getMTTD(rangeId: string): Promise<MTTDResponse> {
    const encoded = encodeURIComponent(rangeId);
    const raw = await this.request<{ scorecard?: unknown; records?: unknown[] }>(
      `/ranges/${encoded}/mttd`,
      { method: 'GET' }
    );
    const records = Array.isArray(raw?.records) ? raw.records.map(normalizeMTTDRecord) : [];
    return {
      records,
      scorecard: normalizeScorecard(raw?.scorecard, records),
    };
  }

  async getLogs(rangeId: string): Promise<ExecutionLogEntry[]> {
    const encoded = encodeURIComponent(rangeId);
    const raw = await this.request<{ logs?: unknown[] }>(`/ranges/${encoded}/logs`, {
      method: 'GET',
    });
    const list = Array.isArray(raw?.logs) ? raw.logs : [];
    return list.map((l) => normalizeLogEntry(l, rangeId));
  }

  async submitTriage(rangeId: string, body: TriageRequest): Promise<TriageOrContainResponse> {
    const encoded = encodeURIComponent(rangeId);
    const raw = await this.request<{ record?: unknown; scorecard?: unknown }>(
      `/ranges/${encoded}/triage`,
      {
        method: 'POST',
        body: JSON.stringify(body),
      }
    );
    const record = normalizeMTTDRecord(raw?.record);
    const hasScorecard =
      Boolean(raw?.scorecard) &&
      typeof raw?.scorecard === 'object' &&
      !Array.isArray(raw?.scorecard) &&
      Object.keys(raw.scorecard as Record<string, unknown>).length > 0;
    return {
      record,
      scorecard: hasScorecard ? normalizeScorecard(raw?.scorecard) : undefined,
    };
  }

  async submitContain(rangeId: string, body: ContainRequest): Promise<TriageOrContainResponse> {
    const encoded = encodeURIComponent(rangeId);
    const raw = await this.request<{ record?: unknown; scorecard?: unknown }>(
      `/ranges/${encoded}/contain`,
      {
        method: 'POST',
        body: JSON.stringify(body),
      }
    );
    const record = normalizeMTTDRecord(raw?.record);
    const hasScorecard =
      Boolean(raw?.scorecard) &&
      typeof raw?.scorecard === 'object' &&
      !Array.isArray(raw?.scorecard) &&
      Object.keys(raw.scorecard as Record<string, unknown>).length > 0;
    return {
      record,
      scorecard: hasScorecard ? normalizeScorecard(raw?.scorecard) : undefined,
    };
  }

  async sendC2Control(rangeId: string, body: C2ControlRequest): Promise<C2ControlResponse> {
    const encoded = encodeURIComponent(rangeId);
    const raw = await this.request<{ status?: string; dispatched?: number }>(
      `/ranges/${encoded}/c2/control`,
      {
        method: 'POST',
        body: JSON.stringify({
          agent_id: body.agent_id ?? '',
          action: body.action,
          task_id: body.task_id ?? '',
        }),
      }
    );
    return {
      status: typeof raw?.status === 'string' ? raw.status : 'ok',
      dispatched: typeof raw?.dispatched === 'number' ? raw.dispatched : 0,
    };
  }
}
