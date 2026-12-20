// SPDX-License-Identifier: MPL-2.0

import {
  computeScorecardFromRecords,
  normalizeAlert,
  normalizeLogEntry,
  normalizeMTTDRecord,
  normalizeRangeSummary,
  normalizeScorecard,
  normalizeTopology,
} from '../api/normalize';
import type {
  ActiveTask,
  AgentTelemetry,
  MTTDRecord,
  PurpleScorecardSummary,
  RangeDetailResponse,
  RangeLiveState,
  RangeSummary,
  WSEventFrame,
} from '../types/meteor';
import { diffSeconds } from '../utils/format';

const MAX_LOG_ENTRIES = 1000;
const MAX_ALERT_ENTRIES = 250;

export function createInitialRangeState(): RangeLiveState {
  return {
    range: null,
    topology: null,
    agents: {},
    scorecard: computeScorecardFromRecords([]),
    records: [],
    logs: [],
    alerts: [],
    tasks: {},
    c2Paused: false,
    lastEventAt: null,
  };
}

export type RangeAction =
  | { type: 'RESET' }
  | { type: 'HYDRATE_DETAIL'; detail: RangeDetailResponse }
  | { type: 'APPLY_RECORD_UPDATE'; record: MTTDRecord; scorecard?: PurpleScorecardSummary }
  | { type: 'SET_C2_PAUSED'; paused: boolean }
  | { type: 'WS_FRAME'; frame: WSEventFrame };

function upsertRecord(records: MTTDRecord[], incoming: MTTDRecord): MTTDRecord[] {
  if (!incoming.task_id) return records;
  const idx = records.findIndex((r) => r.task_id === incoming.task_id);
  if (idx === -1) {
    return [...records, incoming];
  }
  const prev = records[idx];
  const startedAt = incoming.started_at || prev.started_at;
  const alertedAt = incoming.alerted_at ?? prev.alerted_at;
  const triagedAt = incoming.triaged_at ?? prev.triaged_at;
  const containedAt = incoming.contained_at ?? prev.contained_at;

  const mttdSec =
    incoming.mttd_sec !== null && incoming.mttd_sec !== undefined
      ? incoming.mttd_sec
      : diffSeconds(startedAt, alertedAt) ?? prev.mttd_sec ?? null;
  const mtttSec =
    incoming.mttt_sec !== null && incoming.mttt_sec !== undefined
      ? incoming.mttt_sec
      : diffSeconds(alertedAt, triagedAt) ?? prev.mttt_sec ?? null;
  const mttcSec =
    incoming.mttc_sec !== null && incoming.mttc_sec !== undefined
      ? incoming.mttc_sec
      : diffSeconds(alertedAt, containedAt) ?? prev.mttc_sec ?? null;

  const merged: MTTDRecord = {
    ...prev,
    ...incoming,
    // Keep non-empty existing metadata when partial updates arrive.
    range_id: incoming.range_id || prev.range_id,
    target_host: incoming.target_host || prev.target_host,
    mitre_technique_id: incoming.mitre_technique_id || prev.mitre_technique_id,
    command_hash: incoming.command_hash || prev.command_hash,
    started_at: startedAt,
    alerted_at: alertedAt,
    triaged_at: triagedAt,
    contained_at: containedAt,
    mttd_sec: mttdSec,
    mttt_sec: mtttSec,
    mttc_sec: mttcSec,
    triage_analyst: incoming.triage_analyst ?? prev.triage_analyst,
    triage_notes: incoming.triage_notes ?? prev.triage_notes,
    containment_analyst: incoming.containment_analyst ?? prev.containment_analyst,
    containment_action: incoming.containment_action ?? prev.containment_action,
    siem_provider: incoming.siem_provider ?? prev.siem_provider,
    source_agent_id: incoming.source_agent_id ?? prev.source_agent_id,
  };
  const next = records.slice();
  next[idx] = merged;
  return next;
}

function mergeRangeSummary(
  prev: RangeSummary | null,
  incoming: RangeSummary,
  rawPayload: Record<string, unknown>,
  fallbackRangeId: string
): RangeSummary {
  if (!prev) {
    return {
      ...incoming,
      range_id: incoming.range_id || fallbackRangeId,
      name: incoming.name || incoming.range_id || fallbackRangeId,
    };
  }
  const hasExplicitStatus =
    typeof rawPayload.status === 'string' && rawPayload.status.trim().length > 0 ||
    typeof rawPayload.Status === 'string' && rawPayload.Status.trim().length > 0;
  return {
    range_id: incoming.range_id || prev.range_id || fallbackRangeId,
    name: incoming.name || prev.name,
    status: hasExplicitStatus ? incoming.status : prev.status,
    owner_id: incoming.owner_id ?? prev.owner_id,
    node_count: incoming.node_count ?? prev.node_count,
    network_count: incoming.network_count ?? prev.network_count,
    telemetry_provider: incoming.telemetry_provider ?? prev.telemetry_provider,
    created_at: incoming.created_at ?? prev.created_at,
    updated_at: incoming.updated_at ?? prev.updated_at,
  };
}

function asStr(v: unknown): string {
  return typeof v === 'string' ? v : '';
}

function asNum(v: unknown, fallback = 0): number {
  return typeof v === 'number' && Number.isFinite(v) ? v : fallback;
}

function mergeAgentPatch(
  agents: Record<string, AgentTelemetry>,
  agentId: string,
  patch: Partial<AgentTelemetry>
): Record<string, AgentTelemetry> {
  if (!agentId) return agents;
  const existing: AgentTelemetry = agents[agentId] ?? {
    agent_id: agentId,
    connected: true,
    cpu_pct: 0,
    memory_mb: 0,
    active_workers: 0,
    queue_depth: 0,
  };
  return {
    ...agents,
    [agentId]: {
      ...existing,
      ...patch,
      agent_id: agentId,
    },
  };
}

export function rangeStateReducer(state: RangeLiveState, action: RangeAction): RangeLiveState {
  switch (action.type) {
    case 'RESET':
      return createInitialRangeState();

    case 'SET_C2_PAUSED':
      return { ...state, c2Paused: action.paused };

    case 'HYDRATE_DETAIL': {
      const { detail } = action;
      const isSameRange =
        state.range !== null && state.range.range_id === detail.range.range_id;
      const agentsMap: Record<string, AgentTelemetry> = {};
      for (const a of detail.agents) {
        if (a.agent_id) {
          agentsMap[a.agent_id] = a;
        }
      }
      const nextTasks: Record<string, ActiveTask> = isSameRange ? { ...state.tasks } : {};
      for (const r of detail.records) {
        if (!nextTasks[r.task_id]) {
          nextTasks[r.task_id] = {
            task_id: r.task_id,
            agent_id: r.source_agent_id || '',
            target_host: r.target_host,
            mitre_technique_id: r.mitre_technique_id,
            command_hash: r.command_hash,
            status: 'completed',
            started_at: r.started_at,
          };
        }
      }
      return {
        ...state,
        range: detail.range,
        topology: detail.topology,
        agents: agentsMap,
        records: detail.records,
        scorecard: detail.scorecard,
        logs: detail.logs.slice(-MAX_LOG_ENTRIES),
        alerts: isSameRange ? state.alerts : [],
        tasks: nextTasks,
        c2Paused: isSameRange ? state.c2Paused : false,
        lastEventAt: isSameRange ? state.lastEventAt : null,
      };
    }

    case 'APPLY_RECORD_UPDATE': {
      const records = upsertRecord(state.records, action.record);
      const scorecard = action.scorecard
        ? normalizeScorecard(action.scorecard, records)
        : computeScorecardFromRecords(records);
      return {
        ...state,
        records,
        scorecard,
      };
    }

    case 'WS_FRAME': {
      const { frame } = action;
      const payload = frame.payload ?? {};
      const baseNext: RangeLiveState = {
        ...state,
        lastEventAt: frame.timestamp,
      };

      switch (frame.type) {
        case 'heartbeat': {
          const agentId = asStr(payload.agent_id || payload.AgentID);
          if (!agentId) return baseNext;
          return {
            ...baseNext,
            agents: mergeAgentPatch(state.agents, agentId, {
              connected: true,
              cpu_pct: asNum(payload.cpu_pct ?? payload.CPUPct, state.agents[agentId]?.cpu_pct ?? 0),
              memory_mb: asNum(
                payload.memory_mb ?? payload.MemoryMB,
                state.agents[agentId]?.memory_mb ?? 0
              ),
              active_workers: asNum(
                payload.active_workers ?? payload.ActiveWorkers,
                state.agents[agentId]?.active_workers ?? 0
              ),
              queue_depth: asNum(
                payload.queue_depth ?? payload.QueueDepth,
                state.agents[agentId]?.queue_depth ?? 0
              ),
              last_heartbeat: frame.timestamp,
            }),
          };
        }

        case 'agent_disconnected': {
          const agentId = asStr(payload.agent_id || payload.AgentID);
          if (!agentId) return baseNext;
          const sysLog = normalizeLogEntry(
            {
              range_id: frame.range_id,
              task_id: 'c2',
              agent_id: agentId,
              stream: 'system',
              chunk: `Agent ${agentId} disconnected from C2 control stream`,
              timestamp: frame.timestamp,
            },
            frame.range_id
          );
          return {
            ...baseNext,
            agents: mergeAgentPatch(state.agents, agentId, {
              connected: false,
              active_workers: 0,
            }),
            logs: [...state.logs, sysLog].slice(-MAX_LOG_ENTRIES),
          };
        }

        case 'task_queued': {
          const taskId = asStr(payload.task_id || payload.TaskID);
          const agentId = asStr(payload.agent_id || payload.AgentID);
          if (!taskId) return baseNext;
          const task: ActiveTask = {
            ...state.tasks[taskId],
            task_id: taskId,
            agent_id: agentId || state.tasks[taskId]?.agent_id || '',
            target_host:
              asStr(payload.target_host || payload.TargetHost) || state.tasks[taskId]?.target_host,
            mitre_technique_id:
              asStr(payload.mitre_technique_id || payload.MitreTechniqueID) ||
              state.tasks[taskId]?.mitre_technique_id,
            status: 'queued',
            priority: asNum(payload.priority, state.tasks[taskId]?.priority ?? 0),
          };
          return {
            ...baseNext,
            agents: agentId ? mergeAgentPatch(state.agents, agentId, { connected: true }) : state.agents,
            tasks: { ...state.tasks, [taskId]: task },
          };
        }

        case 'task_started': {
          const taskId = asStr(payload.task_id || payload.TaskID);
          const agentId = asStr(payload.agent_id || payload.AgentID);
          if (!taskId) return baseNext;
          const targetHost =
            asStr(payload.target_host || payload.TargetHost) || state.tasks[taskId]?.target_host || '';
          const mitreId =
            asStr(payload.mitre_technique_id || payload.MitreTechniqueID) ||
            state.tasks[taskId]?.mitre_technique_id ||
            '';
          const cmdHash =
            asStr(payload.command_hash || payload.process_cmd_hash || payload.ProcessCmdHash) ||
            state.tasks[taskId]?.command_hash ||
            '';
          const startedAt = asStr(payload.started_at || payload.StartedAt) || frame.timestamp;

          const task: ActiveTask = {
            ...state.tasks[taskId],
            task_id: taskId,
            agent_id: agentId || state.tasks[taskId]?.agent_id || '',
            target_host: targetHost,
            mitre_technique_id: mitreId,
            command_hash: cmdHash,
            status: 'running',
            started_at: startedAt,
          };

          const records = upsertRecord(state.records, {
            range_id: frame.range_id || state.range?.range_id || '',
            task_id: taskId,
            target_host: targetHost,
            mitre_technique_id: mitreId,
            command_hash: cmdHash,
            started_at: startedAt,
            source_agent_id: agentId || undefined,
            siem_provider: state.topology?.telemetry?.provider,
          });

          return {
            ...baseNext,
            agents: agentId ? mergeAgentPatch(state.agents, agentId, { connected: true }) : state.agents,
            tasks: { ...state.tasks, [taskId]: task },
            records,
            scorecard: computeScorecardFromRecords(records),
          };
        }

        case 'task_log': {
          const entry = normalizeLogEntry(
            {
              ...payload,
              range_id: frame.range_id,
              timestamp: asStr(payload.timestamp) || frame.timestamp,
            },
            frame.range_id
          );
          const agentId = entry.agent_id;
          return {
            ...baseNext,
            agents:
              agentId && agentId !== 'orchestrator'
                ? mergeAgentPatch(state.agents, agentId, { connected: true })
                : state.agents,
            logs: [...state.logs, entry].slice(-MAX_LOG_ENTRIES),
          };
        }

        case 'task_completed': {
          const taskId = asStr(payload.task_id || payload.TaskID);
          const agentId = asStr(payload.agent_id || payload.AgentID);
          if (!taskId) return baseNext;
          const exitCode = asNum(payload.exit_code ?? payload.ExitCode, 0);
          const errorMessage = asStr(payload.error_message || payload.ErrorMessage);
          const status =
            errorMessage.toLowerCase().includes('abort')
              ? 'aborted'
              : exitCode === 0 && !errorMessage
                ? 'completed'
                : 'failed';

          const task: ActiveTask = {
            ...state.tasks[taskId],
            task_id: taskId,
            agent_id: agentId || state.tasks[taskId]?.agent_id || '',
            status,
            exit_code: exitCode,
            error_message: errorMessage || undefined,
            finished_at: asStr(payload.finished_at || payload.FinishedAt) || frame.timestamp,
          };

          const summaryLog = normalizeLogEntry(
            {
              range_id: frame.range_id,
              task_id: taskId,
              agent_id: agentId || 'agent',
              stream: status === 'completed' ? 'system' : 'stderr',
              chunk: `Task ${taskId} ${status} (exit=${exitCode})${errorMessage ? `: ${errorMessage}` : ''}`,
              timestamp: frame.timestamp,
            },
            frame.range_id
          );

          return {
            ...baseNext,
            tasks: { ...state.tasks, [taskId]: task },
            logs: [...state.logs, summaryLog].slice(-MAX_LOG_ENTRIES),
          };
        }

        case 'alert': {
          const alert = normalizeAlert({
            ...payload,
            timestamp: asStr(payload.timestamp) || frame.timestamp,
          });
          const deduped = state.alerts.filter((a) => a.alert_id !== alert.alert_id);
          return {
            ...baseNext,
            alerts: [alert, ...deduped].slice(0, MAX_ALERT_ENTRIES),
          };
        }

        case 'mttd_updated':
        case 'triage_updated':
        case 'containment_updated': {
          const rawRecords = Array.isArray(payload.records)
            ? payload.records.map(normalizeMTTDRecord)
            : null;
          let records = state.records;
          if (rawRecords) {
            records = rawRecords;
          } else {
            const rawRec = payload.record ?? payload;
            const normalized = normalizeMTTDRecord(rawRec);
            if (normalized.task_id) {
              records = upsertRecord(state.records, normalized);
            }
          }
          const scorecard = payload.scorecard
            ? normalizeScorecard(payload.scorecard, records)
            : computeScorecardFromRecords(records);

          return {
            ...baseNext,
            records,
            scorecard,
          };
        }

        case 'range_updated': {
          const rawRange =
            payload.range && typeof payload.range === 'object' && !Array.isArray(payload.range)
              ? (payload.range as Record<string, unknown>)
              : payload;
          const summary = normalizeRangeSummary(rawRange);
          const nextTopology = payload.topology
            ? normalizeTopology(payload.topology)
            : state.topology;
          return {
            ...baseNext,
            range: mergeRangeSummary(state.range, summary, rawRange, frame.range_id),
            topology: nextTopology,
          };
        }
      }
    }
  }
}
