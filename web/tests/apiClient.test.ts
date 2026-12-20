// SPDX-License-Identifier: MPL-2.0

import { describe, expect, it, vi } from 'vitest';
import { ApiError, MeteorApiClient } from '../src/api/client';

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

describe('MeteorApiClient', () => {
  it('injects Authorization Bearer token on authenticated endpoints and skips it on /health', async () => {
    const calls: Array<{ url: string; headers: Headers; method: string; body?: string }> = [];
    const fetchImpl: typeof fetch = vi.fn(async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      const headers = new Headers(init?.headers);
      calls.push({
        url,
        headers,
        method: init?.method ?? 'GET',
        body: typeof init?.body === 'string' ? init.body : undefined,
      });

      if (url.endsWith('/health')) {
        return jsonResponse({ status: 'ok', mode: 'postgres', auth_required: true });
      }
      if (url.endsWith('/auth/me')) {
        return jsonResponse({ id: 'u-1', username: 'alice', role: 'operator' });
      }
      return jsonResponse({ ranges: [] });
    });

    const client = new MeteorApiClient({
      baseUrl: 'https://meteor.local/api/v1/',
      token: 'mtr_secret_token',
      fetchImpl,
    });

    const health = await client.getHealth();
    expect(health).toEqual({ status: 'ok', mode: 'postgres', auth_required: true });
    expect(calls[0].headers.get('Authorization')).toBeNull();
    expect(calls[0].url).toBe('https://meteor.local/api/v1/health');

    const me = await client.getMe();
    expect(me).toEqual({ id: 'u-1', username: 'alice', role: 'operator' });
    expect(calls[1].headers.get('Authorization')).toBe('Bearer mtr_secret_token');
  });

  it('sends exact snake_case payloads for triage, contain, and C2 control endpoints', async () => {
    const bodies: Record<string, unknown> = {};
    const fetchImpl: typeof fetch = vi.fn(async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      if (typeof init?.body === 'string') {
        bodies[url] = JSON.parse(init.body);
      }
      if (url.endsWith('/triage')) {
        return jsonResponse({
          record: {
            range_id: 'rng-1',
            task_id: 'step-1',
            target_host: '192.168.10.10',
            mitre_technique_id: 'T1087.001',
            command_hash: 'abcdef123456',
            started_at: '2026-12-20T10:00:00Z',
            alerted_at: '2026-12-20T10:00:04Z',
            triaged_at: '2026-12-20T10:00:24Z',
            triage_analyst: 'alice',
            triage_notes: 'Confirmed net user discovery',
          },
          scorecard: {
            total_steps: 1,
            detected_steps: 1,
            triaged_steps: 1,
            contained_steps: 0,
            detection_rate_pct: 100,
            triage_rate_pct: 100,
            containment_rate_pct: 0,
            mean_mttd_sec: 4,
            mean_mttt_sec: 20,
            mean_mttc_sec: 0,
          },
        });
      }
      if (url.endsWith('/contain')) {
        return jsonResponse({
          record: {
            range_id: 'rng-1',
            task_id: 'step-1',
            target_host: '192.168.10.10',
            mitre_technique_id: 'T1087.001',
            command_hash: 'abcdef123456',
            started_at: '2026-12-20T10:00:00Z',
            alerted_at: '2026-12-20T10:00:04Z',
            triaged_at: '2026-12-20T10:00:24Z',
            contained_at: '2026-12-20T10:00:54Z',
            containment_action: 'isolate-vlan',
          },
          scorecard: {
            total_steps: 1,
            detected_steps: 1,
            triaged_steps: 1,
            contained_steps: 1,
            detection_rate_pct: 100,
            triage_rate_pct: 100,
            containment_rate_pct: 100,
            mean_mttd_sec: 4,
            mean_mttt_sec: 20,
            mean_mttc_sec: 50,
          },
        });
      }
      if (url.endsWith('/c2/control')) {
        return jsonResponse({ status: 'ok', dispatched: 2 });
      }
      return jsonResponse({});
    });

    const client = new MeteorApiClient({ baseUrl: '/api/v1', token: 'tok', fetchImpl });

    const triaged = await client.submitTriage('rng-1', {
      task_id: 'step-1',
      analyst: 'alice',
      notes: 'Confirmed net user discovery',
    });
    expect(bodies['/api/v1/ranges/rng-1/triage']).toEqual({
      task_id: 'step-1',
      analyst: 'alice',
      notes: 'Confirmed net user discovery',
    });
    expect(triaged.record.mttt_sec).toBe(20);
    expect(triaged.scorecard?.triage_rate_pct).toBe(100);

    const contained = await client.submitContain('rng-1', {
      task_id: 'step-1',
      analyst: 'alice',
      action: 'isolate-vlan',
    });
    expect(bodies['/api/v1/ranges/rng-1/contain']).toEqual({
      task_id: 'step-1',
      analyst: 'alice',
      action: 'isolate-vlan',
    });
    expect(contained.record.mttc_sec).toBe(50);

    const ctrl = await client.sendC2Control('rng-1', {
      agent_id: 'attacker-bot',
      action: 'prioritize',
      task_id: 'step-2',
    });
    expect(bodies['/api/v1/ranges/rng-1/c2/control']).toEqual({
      agent_id: 'attacker-bot',
      action: 'prioritize',
      task_id: 'step-2',
    });
    expect(ctrl).toEqual({ status: 'ok', dispatched: 2 });
  });

  it('throws structured ApiError on 401, 403, and network failures', async () => {
    const client401 = new MeteorApiClient({
      baseUrl: '/api/v1',
      fetchImpl: vi.fn(async () => jsonResponse({ error: 'invalid bearer token', code: 'UNAUTHORIZED' }, 401)),
    });
    await expect(client401.getMe()).rejects.toMatchObject({
      name: 'ApiError',
      status: 401,
      code: 'UNAUTHORIZED',
      message: 'invalid bearer token',
    });

    const client403 = new MeteorApiClient({
      baseUrl: '/api/v1',
      fetchImpl: vi.fn(async () => jsonResponse({ error: 'operator role required' }, 403)),
    });
    await expect(client403.sendC2Control('r1', { action: 'pause' })).rejects.toMatchObject({
      status: 403,
      message: 'operator role required',
    });

    const clientNet = new MeteorApiClient({
      baseUrl: '/api/v1',
      fetchImpl: vi.fn(async () => {
        throw new TypeError('Failed to fetch');
      }),
    });
    await expect(clientNet.listRanges()).rejects.toBeInstanceOf(ApiError);
    await expect(clientNet.listRanges()).rejects.toMatchObject({
      status: 0,
      code: 'NETWORK_ERROR',
    });
  });

  it('returns undefined scorecard when /triage or /contain omits scorecard in response', async () => {
    const fetchImpl: typeof fetch = vi.fn(async () =>
      jsonResponse({
        record: {
          range_id: 'rng-1',
          task_id: 'step-9',
          started_at: '2026-12-20T10:00:00Z',
          alerted_at: '2026-12-20T10:00:03Z',
          triaged_at: '2026-12-20T10:00:13Z',
        },
      })
    );
    const client = new MeteorApiClient({ baseUrl: '/api/v1', token: 'tok', fetchImpl });
    const res = await client.submitTriage('rng-1', {
      task_id: 'step-9',
      analyst: 'alice',
      notes: 'ok',
    });
    expect(res.scorecard).toBeUndefined();
    expect(res.record.mttt_sec).toBe(10);
  });
});
