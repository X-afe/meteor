// SPDX-License-Identifier: MPL-2.0

export type StorageMode = 'sqlite' | 'postgres';
export type UserRole = 'admin' | 'operator' | 'viewer';
export type ConnectionStatus = 'CONNECTED' | 'RECONNECTING' | 'OFFLINE';
export type C2ControlAction = 'pause' | 'resume' | 'prioritize' | 'abort' | 'kill_switch';
export type SIEMProvider = 'wazuh' | 'elk' | 'custom' | string;

export interface HealthResponse {
  status: string;
  mode: StorageMode;
  auth_required: boolean;
}

export interface AuthUser {
  id: string;
  username: string;
  role: UserRole;
}

export interface NetworkSpec {
  name: string;
  cidr: string;
  vlan_id?: number;
  management?: boolean;
  egress: string;
}

export interface NodeInterfaceSpec {
  network: string;
  ip: string;
}

export interface NodeSpec {
  id: string;
  image: string;
  vcpu: number;
  ram_mb: number;
  tpm?: boolean;
  ad_domain?: string;
  interfaces: NodeInterfaceSpec[];
  roles: string[];
}

export interface TopologyMetadata {
  name: string;
  description?: string;
  author?: string;
  license?: string;
}

export interface TelemetrySpec {
  provider: SIEMProvider;
  webhook_port: number;
  webhook_tls?: boolean;
}

export interface Topology {
  apiVersion?: string;
  kind?: string;
  metadata?: TopologyMetadata;
  networks: NetworkSpec[];
  nodes: NodeSpec[];
  telemetry?: TelemetrySpec;
}

export interface TopologyResponse {
  range_id: string;
  networks: NetworkSpec[];
  nodes: NodeSpec[];
}

export interface RangeSummary {
  range_id: string;
  name: string;
  status: string;
  owner_id?: string;
  node_count?: number;
  network_count?: number;
  telemetry_provider?: SIEMProvider;
  created_at?: string;
  updated_at?: string;
}

export interface AgentTelemetry {
  agent_id: string;
  hostname?: string;
  os?: string;
  arch?: string;
  ip_addresses?: string[];
  privilege_level?: string;
  connected: boolean;
  cpu_pct: number;
  memory_mb: number;
  active_workers: number;
  queue_depth: number;
  last_heartbeat?: string;
}

export interface MTTDRecord {
  range_id: string;
  task_id: string;
  target_host: string;
  mitre_technique_id: string;
  command_hash: string;
  started_at: string;
  alerted_at?: string | null;
  triaged_at?: string | null;
  contained_at?: string | null;
  mttd_sec?: number | null;
  mttt_sec?: number | null;
  mttc_sec?: number | null;
  triage_analyst?: string;
  triage_notes?: string;
  containment_analyst?: string;
  containment_action?: string;
  siem_provider?: SIEMProvider;
  source_agent_id?: string;
}

export interface PurpleScorecardSummary {
  total_steps: number;
  detected_steps: number;
  triaged_steps: number;
  contained_steps: number;
  detection_rate_pct: number;
  triage_rate_pct: number;
  containment_rate_pct: number;
  mean_mttd_sec: number;
  min_mttd_sec?: number;
  max_mttd_sec?: number;
  mean_mttt_sec: number;
  mean_mttc_sec: number;
}

export interface ExecutionLogEntry {
  id: string;
  range_id: string;
  task_id: string;
  agent_id: string;
  stream: 'stdout' | 'stderr' | 'system' | string;
  chunk: string;
  timestamp: string;
}

export interface AlertEventItem {
  alert_id: string;
  provider: SIEMProvider;
  timestamp: string;
  source_ip: string;
  agent_name?: string;
  rule_id: string;
  description: string;
  mitre_ids: string[];
  command_line?: string;
  command_hash?: string;
  severity?: string;
}

export type TaskStatus = 'queued' | 'running' | 'paused' | 'completed' | 'aborted' | 'failed';

export interface ActiveTask {
  task_id: string;
  agent_id: string;
  target_host?: string;
  mitre_technique_id?: string;
  command_hash?: string;
  status: TaskStatus;
  priority?: number;
  started_at?: string;
  finished_at?: string;
  exit_code?: number;
  error_message?: string;
}

export interface RangeDetailResponse {
  range: RangeSummary;
  topology: Topology;
  agents: AgentTelemetry[];
  scorecard: PurpleScorecardSummary;
  records: MTTDRecord[];
  logs: ExecutionLogEntry[];
}

export interface MTTDResponse {
  scorecard: PurpleScorecardSummary;
  records: MTTDRecord[];
}

export interface TriageRequest {
  task_id: string;
  analyst: string;
  notes: string;
}

export interface ContainRequest {
  task_id: string;
  analyst: string;
  action: string;
}

export interface TriageOrContainResponse {
  record: MTTDRecord;
  scorecard?: PurpleScorecardSummary;
}

export interface C2ControlRequest {
  agent_id?: string;
  action: C2ControlAction;
  task_id?: string;
}

export interface C2ControlResponse {
  status: string;
  dispatched: number;
}

export type WSEventType =
  | 'heartbeat'
  | 'task_started'
  | 'task_queued'
  | 'task_log'
  | 'task_completed'
  | 'agent_disconnected'
  | 'alert'
  | 'mttd_updated'
  | 'triage_updated'
  | 'containment_updated'
  | 'range_updated';

export interface WSEventFrame {
  type: WSEventType;
  range_id: string;
  timestamp: string;
  payload: Record<string, unknown>;
}

export interface RangeLiveState {
  range: RangeSummary | null;
  topology: Topology | null;
  agents: Record<string, AgentTelemetry>;
  scorecard: PurpleScorecardSummary;
  records: MTTDRecord[];
  logs: ExecutionLogEntry[];
  alerts: AlertEventItem[];
  tasks: Record<string, ActiveTask>;
  c2Paused: boolean;
  lastEventAt: string | null;
}
