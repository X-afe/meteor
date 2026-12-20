// SPDX-License-Identifier: MPL-2.0

import type {
  AgentTelemetry,
  AlertEventItem,
  AuthUser,
  ExecutionLogEntry,
  HealthResponse,
  MTTDRecord,
  NetworkSpec,
  NodeInterfaceSpec,
  NodeSpec,
  PurpleScorecardSummary,
  RangeDetailResponse,
  RangeSummary,
  Topology,
  TopologyResponse,
  WSEventFrame,
  WSEventType,
} from '../types/meteor';
import { diffSeconds } from '../utils/format';
import { normalizeRole } from '../utils/rbac';

type RawObj = Record<string, unknown>;

function asObj(v: unknown): RawObj {
  return v && typeof v === 'object' && !Array.isArray(v) ? (v as RawObj) : {};
}

function asArr(v: unknown): unknown[] {
  return Array.isArray(v) ? v : [];
}

function pickString(obj: RawObj, ...keys: string[]): string {
  for (const key of keys) {
    const val = obj[key];
    if (typeof val === 'string' && val.length > 0) return val;
  }
  return '';
}

function pickOptString(obj: RawObj, ...keys: string[]): string | undefined {
  for (const key of keys) {
    const val = obj[key];
    if (typeof val === 'string' && val.length > 0) return val;
  }
  return undefined;
}

function pickNullableString(obj: RawObj, ...keys: string[]): string | null {
  for (const key of keys) {
    const val = obj[key];
    if (typeof val === 'string' && val.length > 0) return val;
    if (val === null) return null;
  }
  return null;
}

function pickNumber(obj: RawObj, fallback: number, ...keys: string[]): number {
  for (const key of keys) {
    const val = obj[key];
    if (typeof val === 'number' && Number.isFinite(val)) return val;
  }
  return fallback;
}

function pickOptNumber(obj: RawObj, ...keys: string[]): number | undefined {
  for (const key of keys) {
    const val = obj[key];
    if (typeof val === 'number' && Number.isFinite(val)) return val;
  }
  return undefined;
}

function pickBool(obj: RawObj, fallback: boolean, ...keys: string[]): boolean {
  for (const key of keys) {
    const val = obj[key];
    if (typeof val === 'boolean') return val;
  }
  return fallback;
}

// Convert either a seconds float or a Go time.Duration (nanoseconds >= 1e6) to seconds.
function normalizeDurationSec(obj: RawObj, secKeys: string[], nsKeys: string[] = []): number {
  for (const key of secKeys) {
    const val = obj[key];
    if (typeof val === 'number' && Number.isFinite(val)) {
      return Math.max(0, val);
    }
  }
  for (const key of nsKeys) {
    const val = obj[key];
    if (typeof val === 'number' && Number.isFinite(val)) {
      return Math.max(0, val > 10_000 ? val / 1e9 : val);
    }
  }
  return 0;
}

export function normalizeHealth(raw: unknown): HealthResponse {
  const o = asObj(raw);
  const modeRaw = pickString(o, 'mode').toLowerCase();
  return {
    status: pickString(o, 'status') || 'ok',
    mode: modeRaw === 'postgres' ? 'postgres' : 'sqlite',
    auth_required: pickBool(o, false, 'auth_required', 'authRequired'),
  };
}

export function normalizeAuthUser(raw: unknown): AuthUser {
  const o = asObj(raw);
  return {
    id: pickString(o, 'id', 'ID'),
    username: pickString(o, 'username', 'Username') || 'operator',
    role: normalizeRole(o.role ?? o.Role),
  };
}

export function normalizeNetwork(raw: unknown): NetworkSpec {
  const o = asObj(raw);
  return {
    name: pickString(o, 'name', 'Name'),
    cidr: pickString(o, 'cidr', 'CIDR'),
    vlan_id: pickOptNumber(o, 'vlan_id', 'vlanId', 'VLANID'),
    management: pickBool(o, false, 'management', 'Management'),
    egress: pickString(o, 'egress', 'Egress') || 'deny',
  };
}

export function normalizeNodeInterface(raw: unknown): NodeInterfaceSpec {
  const o = asObj(raw);
  return {
    network: pickString(o, 'network', 'Network'),
    ip: pickString(o, 'ip', 'IP'),
  };
}

export function normalizeNode(raw: unknown): NodeSpec {
  const o = asObj(raw);
  const interfaces = asArr(o.interfaces ?? o.Interfaces).map(normalizeNodeInterface);
  const roles = asArr(o.roles ?? o.Roles).filter((r): r is string => typeof r === 'string');
  return {
    id: pickString(o, 'id', 'ID'),
    image: pickString(o, 'image', 'Image'),
    vcpu: pickNumber(o, 1, 'vcpu', 'VCPU'),
    ram_mb: pickNumber(o, 1024, 'ram_mb', 'ramMb', 'RAMMB'),
    tpm: pickBool(o, false, 'tpm', 'TPM'),
    ad_domain: pickOptString(o, 'ad_domain', 'adDomain', 'ADDomain'),
    interfaces,
    roles,
  };
}

export function normalizeTopology(raw: unknown): Topology {
  const o = asObj(raw);
  const metaObj = asObj(o.metadata ?? o.Metadata);
  const telObj = asObj(o.telemetry ?? o.Telemetry);

  return {
    apiVersion: pickOptString(o, 'apiVersion', 'APIVersion'),
    kind: pickOptString(o, 'kind', 'Kind'),
    metadata:
      Object.keys(metaObj).length > 0
        ? {
            name: pickString(metaObj, 'name', 'Name'),
            description: pickOptString(metaObj, 'description', 'Description'),
            author: pickOptString(metaObj, 'author', 'Author'),
            license: pickOptString(metaObj, 'license', 'License'),
          }
        : undefined,
    networks: asArr(o.networks ?? o.Networks).map(normalizeNetwork),
    nodes: asArr(o.nodes ?? o.Nodes).map(normalizeNode),
    telemetry:
      Object.keys(telObj).length > 0
        ? {
            provider: pickString(telObj, 'provider', 'Provider') || 'wazuh',
            webhook_port: pickNumber(telObj, 8443, 'webhook_port', 'WebhookPort'),
            webhook_tls:
              typeof telObj.webhook_tls === 'boolean'
                ? telObj.webhook_tls
                : typeof telObj.WebhookTLS === 'boolean'
                  ? telObj.WebhookTLS
                  : undefined,
          }
        : undefined,
  };
}

export function normalizeTopologyResponse(raw: unknown): TopologyResponse {
  const o = asObj(raw);
  return {
    range_id: pickString(o, 'range_id', 'rangeId', 'RangeID'),
    networks: asArr(o.networks ?? o.Networks).map(normalizeNetwork),
    nodes: asArr(o.nodes ?? o.Nodes).map(normalizeNode),
  };
}

export function normalizeRangeSummary(raw: unknown): RangeSummary {
  const o = asObj(raw);
  const topo = asObj(o.topology ?? o.Topology);
  const nodesCount = asArr(topo.nodes ?? topo.Nodes).length;
  const netsCount = asArr(topo.networks ?? topo.Networks).length;
  const tel = asObj(topo.telemetry ?? topo.Telemetry);

  return {
    range_id: pickString(o, 'range_id', 'id', 'RangeID'),
    name: pickString(o, 'name', 'Name') || pickString(o, 'range_id', 'id', 'RangeID'),
    status: pickString(o, 'status', 'Status') || 'unknown',
    owner_id: pickOptString(o, 'owner_id', 'ownerId', 'OwnerID'),
    node_count: pickOptNumber(o, 'node_count', 'nodeCount') ?? (nodesCount > 0 ? nodesCount : undefined),
    network_count:
      pickOptNumber(o, 'network_count', 'networkCount') ?? (netsCount > 0 ? netsCount : undefined),
    telemetry_provider:
      pickOptString(o, 'telemetry_provider', 'provider') ?? pickOptString(tel, 'provider', 'Provider'),
    created_at: pickOptString(o, 'created_at', 'CreatedAt'),
    updated_at: pickOptString(o, 'updated_at', 'UpdatedAt'),
  };
}

export function normalizeAgent(raw: unknown): AgentTelemetry {
  const o = asObj(raw);
  const ips = asArr(o.ip_addresses ?? o.IPAddresses).filter(
    (ip): ip is string => typeof ip === 'string'
  );
  return {
    agent_id: pickString(o, 'agent_id', 'AgentID', 'id'),
    hostname: pickOptString(o, 'hostname', 'Hostname'),
    os: pickOptString(o, 'os', 'OS'),
    arch: pickOptString(o, 'arch', 'Arch'),
    ip_addresses: ips.length > 0 ? ips : undefined,
    privilege_level: pickOptString(o, 'privilege_level', 'PrivilegeLevel'),
    connected: pickBool(o, true, 'connected', 'Connected'),
    cpu_pct: pickNumber(o, 0, 'cpu_pct', 'CPUPct'),
    memory_mb: pickNumber(o, 0, 'memory_mb', 'MemoryMB'),
    active_workers: pickNumber(o, 0, 'active_workers', 'ActiveWorkers'),
    queue_depth: pickNumber(o, 0, 'queue_depth', 'QueueDepth'),
    last_heartbeat: pickOptString(o, 'last_heartbeat', 'timestamp', 'Timestamp'),
  };
}

export function normalizeMTTDRecord(raw: unknown): MTTDRecord {
  const o = asObj(raw);
  const startedAt = pickString(o, 'started_at', 'StartedAt');
  const alertedAt = pickNullableString(o, 'alerted_at', 'detected_at', 'AlertedAt', 'DetectedAt');
  const triagedAt = pickNullableString(o, 'triaged_at', 'TriagedAt');
  const containedAt = pickNullableString(o, 'contained_at', 'ContainedAt');

  const rawMttd = pickOptNumber(o, 'mttd_sec', 'MTTDSec');
  const rawMttt = pickOptNumber(o, 'mttt_sec', 'MTTTSec');
  const rawMttc = pickOptNumber(o, 'mttc_sec', 'MTTCSec');

  return {
    range_id: pickString(o, 'range_id', 'RangeID'),
    task_id: pickString(o, 'task_id', 'TaskID'),
    target_host: pickString(o, 'target_host', 'target_ip', 'TargetHost', 'TargetIP'),
    mitre_technique_id: pickString(o, 'mitre_technique_id', 'mitre_id', 'MitreTechniqueID', 'MitreID'),
    command_hash: pickString(o, 'command_hash', 'CommandHash'),
    started_at: startedAt,
    alerted_at: alertedAt,
    triaged_at: triagedAt,
    contained_at: containedAt,
    mttd_sec: rawMttd ?? diffSeconds(startedAt, alertedAt),
    mttt_sec: rawMttt ?? diffSeconds(alertedAt, triagedAt),
    mttc_sec: rawMttc ?? diffSeconds(alertedAt, containedAt),
    triage_analyst: pickOptString(o, 'triage_analyst', 'TriageAnalyst'),
    triage_notes: pickOptString(o, 'triage_notes', 'TriageNotes'),
    containment_analyst: pickOptString(o, 'containment_analyst', 'ContainmentAnalyst'),
    containment_action: pickOptString(o, 'containment_action', 'ContainmentAction'),
    siem_provider: pickOptString(o, 'siem_provider', 'provider', 'SIEMProvider'),
    source_agent_id: pickOptString(o, 'source_agent_id', 'agent_id', 'AgentID'),
  };
}

export function computeScorecardFromRecords(records: MTTDRecord[]): PurpleScorecardSummary {
  const total = records.length;
  if (total === 0) {
    return {
      total_steps: 0,
      detected_steps: 0,
      triaged_steps: 0,
      contained_steps: 0,
      detection_rate_pct: 0,
      triage_rate_pct: 0,
      containment_rate_pct: 0,
      mean_mttd_sec: 0,
      mean_mttt_sec: 0,
      mean_mttc_sec: 0,
    };
  }

  let detected = 0;
  let triaged = 0;
  let contained = 0;
  let sumMttd = 0;
  let minMttd: number | undefined;
  let maxMttd: number | undefined;
  let sumMttt = 0;
  let sumMttc = 0;

  for (const r of records) {
    const mttd = r.mttd_sec ?? diffSeconds(r.started_at, r.alerted_at);
    if (r.alerted_at && mttd !== null) {
      detected++;
      sumMttd += mttd;
      minMttd = minMttd === undefined ? mttd : Math.min(minMttd, mttd);
      maxMttd = maxMttd === undefined ? mttd : Math.max(maxMttd, mttd);
    }
    const mttt = r.mttt_sec ?? diffSeconds(r.alerted_at, r.triaged_at);
    if (r.triaged_at && mttt !== null) {
      triaged++;
      sumMttt += mttt;
    }
    const mttc = r.mttc_sec ?? diffSeconds(r.alerted_at, r.contained_at);
    if (r.contained_at && mttc !== null) {
      contained++;
      sumMttc += mttc;
    }
  }

  return {
    total_steps: total,
    detected_steps: detected,
    triaged_steps: triaged,
    contained_steps: contained,
    detection_rate_pct: (detected / total) * 100,
    triage_rate_pct: (triaged / total) * 100,
    containment_rate_pct: (contained / total) * 100,
    mean_mttd_sec: detected > 0 ? sumMttd / detected : 0,
    min_mttd_sec: minMttd,
    max_mttd_sec: maxMttd,
    mean_mttt_sec: triaged > 0 ? sumMttt / triaged : 0,
    mean_mttc_sec: contained > 0 ? sumMttc / contained : 0,
  };
}

export function normalizeScorecard(
  raw: unknown,
  fallbackRecords: MTTDRecord[] = []
): PurpleScorecardSummary {
  const o = asObj(raw);
  const computed = computeScorecardFromRecords(fallbackRecords);
  if (Object.keys(o).length === 0) {
    return computed;
  }

  const totalSteps = pickNumber(o, computed.total_steps, 'total_steps', 'TotalSteps');
  const detectedSteps = pickNumber(o, computed.detected_steps, 'detected_steps', 'DetectedSteps');
  const triagedSteps = pickNumber(o, computed.triaged_steps, 'triaged_steps', 'TriagedSteps');
  const containedSteps = pickNumber(o, computed.contained_steps, 'contained_steps', 'ContainedSteps');

  return {
    total_steps: totalSteps,
    detected_steps: detectedSteps,
    triaged_steps: triagedSteps,
    contained_steps: containedSteps,
    detection_rate_pct: pickNumber(
      o,
      computed.detection_rate_pct,
      'detection_rate_pct',
      'DetectionRatePct'
    ),
    triage_rate_pct: pickNumber(o, computed.triage_rate_pct, 'triage_rate_pct', 'TriageRatePct'),
    containment_rate_pct: pickNumber(
      o,
      computed.containment_rate_pct,
      'containment_rate_pct',
      'ContainmentRatePct'
    ),
    mean_mttd_sec:
      normalizeDurationSec(o, ['mean_mttd_sec', 'MeanMTTDSec'], ['mean_mttd', 'MeanMTTD']) ||
      computed.mean_mttd_sec,
    min_mttd_sec:
      pickOptNumber(o, 'min_mttd_sec', 'MinMTTDSec') ?? computed.min_mttd_sec,
    max_mttd_sec:
      pickOptNumber(o, 'max_mttd_sec', 'MaxMTTDSec') ?? computed.max_mttd_sec,
    mean_mttt_sec:
      normalizeDurationSec(o, ['mean_mttt_sec', 'MeanMTTTSec'], ['mean_mttt', 'MeanMTTT']) ||
      computed.mean_mttt_sec,
    mean_mttc_sec:
      normalizeDurationSec(o, ['mean_mttc_sec', 'MeanMTTCSec'], ['mean_mttc', 'MeanMTTC']) ||
      computed.mean_mttc_sec,
  };
}

let logSeqCounter = 0;

export function normalizeLogEntry(raw: unknown, fallbackRangeId = ''): ExecutionLogEntry {
  const o = asObj(raw);
  const ts = pickString(o, 'timestamp', 'Timestamp') || new Date().toISOString();
  const taskId = pickString(o, 'task_id', 'TaskID') || 'system';
  const agentId = pickString(o, 'agent_id', 'AgentID') || 'orchestrator';
  const stream = pickString(o, 'stream', 'Stream') || 'stdout';
  const chunk = pickString(o, 'chunk', 'Chunk', 'message');
  logSeqCounter += 1;

  return {
    id: pickString(o, 'id') || `${ts}-${taskId}-${logSeqCounter}`,
    range_id: pickString(o, 'range_id', 'RangeID') || fallbackRangeId,
    task_id: taskId,
    agent_id: agentId,
    stream,
    chunk,
    timestamp: ts,
  };
}

export function normalizeAlert(raw: unknown): AlertEventItem {
  const o = asObj(raw);
  const ts = pickString(o, 'timestamp', 'Timestamp') || new Date().toISOString();
  const mitre = asArr(o.mitre_ids ?? o.MitreIDs).filter((id): id is string => typeof id === 'string');
  const ruleId = pickString(o, 'rule_id', 'RuleID') || 'unknown';
  return {
    alert_id: pickString(o, 'alert_id', 'AlertID', 'id') || `${ts}-${ruleId}`,
    provider: pickString(o, 'provider', 'Provider', 'siem_provider') || 'wazuh',
    timestamp: ts,
    source_ip: pickString(o, 'source_ip', 'SourceIP', 'target_ip') || '-',
    agent_name: pickOptString(o, 'agent_name', 'AgentName'),
    rule_id: ruleId,
    description: pickString(o, 'description', 'Description') || 'SIEM Detection Alert',
    mitre_ids: mitre,
    command_line: pickOptString(o, 'command_line', 'CommandLine'),
    command_hash: pickOptString(o, 'command_hash', 'CommandHash'),
    severity: pickOptString(o, 'severity', 'Severity'),
  };
}

export function normalizeRangeDetail(raw: unknown): RangeDetailResponse {
  const o = asObj(raw);
  const range = normalizeRangeSummary(o.range ?? o);
  const topology = normalizeTopology(o.topology ?? asObj(o.range).topology);
  const agents = asArr(o.agents).map(normalizeAgent);
  const records = asArr(o.records).map(normalizeMTTDRecord);
  const scorecard = normalizeScorecard(o.scorecard, records);
  const logs = asArr(o.logs).map((l) => normalizeLogEntry(l, range.range_id));

  return {
    range,
    topology,
    agents,
    scorecard,
    records,
    logs,
  };
}

const VALID_WS_TYPES = new Set<WSEventType>([
  'heartbeat',
  'task_started',
  'task_queued',
  'task_log',
  'task_completed',
  'agent_disconnected',
  'alert',
  'mttd_updated',
  'triage_updated',
  'containment_updated',
  'range_updated',
]);

export function parseWSFrame(rawData: string): WSEventFrame | null {
  try {
    const parsed = JSON.parse(rawData) as unknown;
    const o = asObj(parsed);
    const type = pickString(o, 'type') as WSEventType;
    if (!VALID_WS_TYPES.has(type)) {
      return null;
    }
    return {
      type,
      range_id: pickString(o, 'range_id', 'rangeId'),
      timestamp: pickString(o, 'timestamp') || new Date().toISOString(),
      payload: asObj(o.payload),
    };
  } catch {
    return null;
  }
}
