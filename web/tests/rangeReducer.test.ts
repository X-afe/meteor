// SPDX-License-Identifier: MPL-2.0

import { describe, expect, it, vi } from 'vitest';
import {
  buildWebSocketUrl,
  computeBackoffDelay,
  MeteorWebSocketClient,
  type WebSocketLike,
} from '../src/api/ws';
import { createInitialRangeState, rangeStateReducer } from '../src/state/rangeReducer';
import type { ConnectionStatus, WSEventFrame } from '../src/types/meteor';

function makeFrame(
  type: WSEventFrame['type'],
  payload: Record<string, unknown>,
  timestamp = '2026-12-20T12:00:00Z'
): WSEventFrame {
  return {
    type,
    range_id: 'range-alpha',
    timestamp,
    payload,
  };
}

describe('rangeStateReducer WebSocket event merging', () => {
  it('merges heartbeats, task lifecycle, logs, alerts, triage/containment, and disconnects', () => {
    let state = createInitialRangeState();

    // 1. Heartbeat registers agent telemetry and online state
    state = rangeStateReducer(state, {
      type: 'WS_FRAME',
      frame: makeFrame('heartbeat', {
        agent_id: 'target-win01',
        cpu_pct: 42.5,
        memory_mb: 1536,
        active_workers: 2,
        queue_depth: 1,
      }),
    });
    expect(state.agents['target-win01']).toMatchObject({
      agent_id: 'target-win01',
      connected: true,
      cpu_pct: 42.5,
      memory_mb: 1536,
      active_workers: 2,
      queue_depth: 1,
    });

    // 2. Task queued & started
    state = rangeStateReducer(state, {
      type: 'WS_FRAME',
      frame: makeFrame('task_queued', {
        task_id: 'task-1',
        agent_id: 'target-win01',
        target_host: '192.168.10.10',
        mitre_technique_id: 'T1087.001',
      }),
    });
    expect(state.tasks['task-1'].status).toBe('queued');

    state = rangeStateReducer(state, {
      type: 'WS_FRAME',
      frame: makeFrame(
        'task_started',
        {
          task_id: 'task-1',
          agent_id: 'target-win01',
          target_host: '192.168.10.10',
          mitre_technique_id: 'T1087.001',
          command_hash: 'deadbeef1234',
        },
        '2026-12-20T12:00:10Z'
      ),
    });
    expect(state.tasks['task-1'].status).toBe('running');
    expect(state.records).toHaveLength(1);
    expect(state.records[0].task_id).toBe('task-1');

    // 3. Task log appended
    state = rangeStateReducer(state, {
      type: 'WS_FRAME',
      frame: makeFrame('task_log', {
        task_id: 'task-1',
        agent_id: 'target-win01',
        stream: 'stdout',
        chunk: 'Administrator Guest DefaultAccount',
      }),
    });
    expect(state.logs).toHaveLength(1);
    expect(state.logs[0].chunk).toContain('Administrator');

    // 4. SIEM alert streamed
    state = rangeStateReducer(state, {
      type: 'WS_FRAME',
      frame: makeFrame(
        'alert',
        {
          alert_id: 'al-900',
          provider: 'wazuh',
          source_ip: '192.168.10.10',
          rule_id: '60103',
          description: 'Local user enumeration detected',
          mitre_ids: ['T1087.001'],
        },
        '2026-12-20T12:00:15Z'
      ),
    });
    expect(state.alerts).toHaveLength(1);
    expect(state.alerts[0].rule_id).toBe('60103');

    // 5. MTTD + Triage + Containment partial updates preserve range_id and compute record durations
    state = rangeStateReducer(state, {
      type: 'WS_FRAME',
      frame: makeFrame('mttd_updated', {
        record: {
          task_id: 'task-1',
          alerted_at: '2026-12-20T12:00:15Z',
          siem_provider: 'wazuh',
        },
      }),
    });
    expect(state.records[0].range_id).toBe('range-alpha');
    expect(state.records[0].mttd_sec).toBe(5);
    expect(state.scorecard.detected_steps).toBe(1);
    expect(state.scorecard.detection_rate_pct).toBe(100);
    expect(state.scorecard.mean_mttd_sec).toBe(5);

    state = rangeStateReducer(state, {
      type: 'WS_FRAME',
      frame: makeFrame('triage_updated', {
        record: {
          task_id: 'task-1',
          triaged_at: '2026-12-20T12:00:35Z',
          triage_analyst: 'soc-lead',
          triage_notes: 'Confirmed true positive',
        },
      }),
    });
    expect(state.records[0].mttd_sec).toBe(5);
    expect(state.records[0].mttt_sec).toBe(20);
    expect(state.scorecard.triaged_steps).toBe(1);
    expect(state.scorecard.mean_mttt_sec).toBe(20);

    state = rangeStateReducer(state, {
      type: 'WS_FRAME',
      frame: makeFrame('containment_updated', {
        record: {
          task_id: 'task-1',
          contained_at: '2026-12-20T12:01:05Z',
          containment_action: 'host-isolated',
        },
      }),
    });
    expect(state.records[0].range_id).toBe('range-alpha');
    expect(state.records[0].mttd_sec).toBe(5);
    expect(state.records[0].mttt_sec).toBe(20);
    expect(state.records[0].mttc_sec).toBe(50);
    expect(state.scorecard.contained_steps).toBe(1);
    expect(state.scorecard.containment_rate_pct).toBe(100);
    expect(state.scorecard.mean_mttc_sec).toBe(50);

    // 6. Task completed & agent disconnected
    state = rangeStateReducer(state, {
      type: 'WS_FRAME',
      frame: makeFrame('task_completed', {
        task_id: 'task-1',
        agent_id: 'target-win01',
        exit_code: 0,
      }),
    });
    expect(state.tasks['task-1'].status).toBe('completed');

    state = rangeStateReducer(state, {
      type: 'WS_FRAME',
      frame: makeFrame('agent_disconnected', {
        agent_id: 'target-win01',
      }),
    });
    expect(state.agents['target-win01'].connected).toBe(false);
    expect(state.agents['target-win01'].active_workers).toBe(0);
  });

  it('preserves range metadata on partial range_updated and resets cross-range state on HYDRATE_DETAIL', () => {
    let state = rangeStateReducer(createInitialRangeState(), {
      type: 'HYDRATE_DETAIL',
      detail: {
        range: {
          range_id: 'range-alpha',
          name: 'Alpha Lab',
          status: 'running',
          owner_id: 'u-1',
          node_count: 3,
        },
        topology: { networks: [], nodes: [] },
        agents: [],
        scorecard: createInitialRangeState().scorecard,
        records: [],
        logs: [],
      },
    });

    // Partial range_updated must keep existing range_id, name, owner_id, and node_count
    state = rangeStateReducer(state, {
      type: 'WS_FRAME',
      frame: makeFrame('range_updated', { status: 'paused' }),
    });
    expect(state.range).toMatchObject({
      range_id: 'range-alpha',
      name: 'Alpha Lab',
      status: 'paused',
      owner_id: 'u-1',
      node_count: 3,
    });

    // Add alert, task, and paused state to range-alpha
    state = rangeStateReducer(state, { type: 'SET_C2_PAUSED', paused: true });
    state = rangeStateReducer(state, {
      type: 'WS_FRAME',
      frame: makeFrame('alert', {
        alert_id: 'al-alpha',
        provider: 'wazuh',
        source_ip: '10.0.0.10',
        rule_id: '100',
        description: 'Alpha alert',
        mitre_ids: ['T1082'],
      }),
    });
    state = rangeStateReducer(state, {
      type: 'WS_FRAME',
      frame: makeFrame('task_queued', { task_id: 't-alpha', agent_id: 'bot-a' }),
    });
    expect(state.alerts).toHaveLength(1);
    expect(state.tasks['t-alpha']).toBeDefined();

    // Hydrating a different range must not leak range-alpha's alerts, tasks, or c2Paused
    state = rangeStateReducer(state, {
      type: 'HYDRATE_DETAIL',
      detail: {
        range: { range_id: 'range-beta', name: 'Beta Lab', status: 'running' },
        topology: { networks: [], nodes: [] },
        agents: [],
        scorecard: createInitialRangeState().scorecard,
        records: [],
        logs: [],
      },
    });
    expect(state.range?.range_id).toBe('range-beta');
    expect(state.alerts).toHaveLength(0);
    expect(Object.keys(state.tasks)).toHaveLength(0);
    expect(state.c2Paused).toBe(false);
  });
});

describe('MeteorWebSocketClient and backoff math', () => {
  it('builds ws/wss URLs with range_id and token query parameters', () => {
    expect(buildWebSocketUrl('rng-1', 'secret-tok', 'https://soc.example.com/api/v1')).toBe(
      'wss://soc.example.com/ws/events?range_id=rng-1&token=secret-tok'
    );
    expect(buildWebSocketUrl('rng-2', null, 'http://127.0.0.1:8080/api/v1')).toBe(
      'ws://127.0.0.1:8080/ws/events?range_id=rng-2'
    );
  });

  it('computes exponential backoff capped at maxDelayMs', () => {
    expect(computeBackoffDelay(0, 1000, 10000, 0)).toBe(1000);
    expect(computeBackoffDelay(1, 1000, 10000, 0)).toBe(2000);
    expect(computeBackoffDelay(2, 1000, 10000, 0)).toBe(4000);
    expect(computeBackoffDelay(5, 1000, 10000, 0)).toBe(10000);
  });

  it('reconnects with backoff after socket drop and filters frames by range_id', () => {
    vi.useFakeTimers();
    const sockets: WebSocketLike[] = [];
    const statuses: ConnectionStatus[] = [];
    const frames: WSEventFrame[] = [];

    const client = new MeteorWebSocketClient({
      rangeId: 'rng-1',
      token: 'tok',
      apiBase: 'http://127.0.0.1:8080/api/v1',
      baseDelayMs: 500,
      maxDelayMs: 2000,
      onFrame: (f) => frames.push(f),
      onStatusChange: (s) => statuses.push(s),
      wsFactory: () => {
        const fake: WebSocketLike = {
          readyState: 1,
          onopen: null,
          onmessage: null,
          onerror: null,
          onclose: null,
          close: vi.fn(),
        };
        sockets.push(fake);
        return fake;
      },
    });

    client.connect();
    expect(sockets).toHaveLength(1);
    sockets[0].onopen?.(new Event('open'));
    expect(statuses).toEqual(['CONNECTED']);

    // Matching frame is delivered; foreign range_id is ignored
    sockets[0].onmessage?.(
      new MessageEvent('message', {
        data: JSON.stringify({
          type: 'heartbeat',
          range_id: 'rng-1',
          timestamp: '2026-12-20T12:00:00Z',
          payload: { agent_id: 'bot-1' },
        }),
      })
    );
    sockets[0].onmessage?.(
      new MessageEvent('message', {
        data: JSON.stringify({
          type: 'heartbeat',
          range_id: 'rng-other',
          timestamp: '2026-12-20T12:00:00Z',
          payload: { agent_id: 'bot-2' },
        }),
      })
    );
    expect(frames).toHaveLength(1);
    expect(frames[0].payload.agent_id).toBe('bot-1');

    // Simulate drop -> RECONNECTING -> second socket opens -> CONNECTED
    sockets[0].onclose?.(new CloseEvent('close'));
    expect(statuses[statuses.length - 1]).toBe('RECONNECTING');

    vi.advanceTimersByTime(700);
    expect(sockets).toHaveLength(2);
    sockets[1].onopen?.(new Event('open'));
    expect(statuses[statuses.length - 1]).toBe('CONNECTED');

    client.disconnect();
    expect(statuses[statuses.length - 1]).toBe('OFFLINE');
    vi.useRealTimers();
  });
});
