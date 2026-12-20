// SPDX-License-Identifier: MPL-2.0

import {
  useEffect,
  useMemo,
  useRef,
  useState,
  type KeyboardEvent,
  type PointerEvent,
  type WheelEvent,
} from 'react';
import {
  Activity,
  ArrowUpCircle,
  Cpu,
  Globe,
  HardDrive,
  Maximize2,
  Monitor,
  Pause,
  Play,
  RotateCcw,
  Server,
  Shield,
  ShieldOff,
  Square,
  Terminal,
  X,
  ZoomIn,
  ZoomOut,
} from 'lucide-react';
import type {
  ActiveTask,
  AgentTelemetry,
  C2ControlAction,
  ExecutionLogEntry,
  MTTDRecord,
  Topology,
} from '../types/meteor';
import { formatTimestamp, inferNodeOS, stripAnsi } from '../utils/format';
import {
  computeFitViewport,
  computeTopologyLayout,
  type AttackEdgeStatus,
  type PositionedNode,
} from '../utils/topologyLayout';

export interface TopologyVisualizerProps {
  rangeId?: string | null;
  topology: Topology | null;
  agents: Record<string, AgentTelemetry>;
  records: MTTDRecord[];
  logs: ExecutionLogEntry[];
  tasks?: Record<string, ActiveTask>;
  canControlC2: boolean;
  onAgentControl: (agentId: string, action: C2ControlAction, taskId?: string) => Promise<void>;
  expanded?: boolean;
}

const EDGE_COLOR: Record<AttackEdgeStatus, string> = {
  undetected: '#f43f5e',
  detected: '#22d3ee',
  triaged: '#f59e0b',
  contained: '#10b981',
};

const EDGE_STATUS_LABEL: Record<AttackEdgeStatus, string> = {
  undetected: 'UNDETECTED',
  detected: 'DETECTED',
  triaged: 'TRIAGED',
  contained: 'CONTAINED',
};

function roleColorClass(role: string): string {
  const r = role.toLowerCase();
  if (r.includes('attacker')) return 'role-attacker';
  if (r.includes('siem')) return 'role-siem';
  if (r.includes('ad-dc') || r === 'dc') return 'role-dc';
  if (r.includes('fake-internet')) return 'role-fakeinet';
  if (r.includes('meteor-bot')) return 'role-bot';
  return 'role-target';
}

export function TopologyVisualizer({
  rangeId,
  topology,
  agents,
  records,
  logs,
  tasks = {},
  canControlC2,
  onAgentControl,
  expanded = false,
}: TopologyVisualizerProps) {
  const containerRef = useRef<HTMLDivElement | null>(null);
  const [viewport, setViewport] = useState({ x: 0, y: 0, scale: 1 });
  const [isPanning, setIsPanning] = useState(false);
  const panOriginRef = useRef<{ startX: number; startY: number; origX: number; origY: number } | null>(
    null
  );
  const [selectedNodeId, setSelectedNodeId] = useState<string | null>(null);
  const [busyAction, setBusyAction] = useState<string | null>(null);
  const [actionMsg, setActionMsg] = useState<string | null>(null);

  const layout = useMemo(
    () => computeTopologyLayout(topology, records, agents),
    [topology, records, agents]
  );

  // Clear stale node selection and feedback across range switches.
  useEffect(() => {
    setSelectedNodeId(null);
    setActionMsg(null);
    setBusyAction(null);
  }, [rangeId]);

  // Clear previous node's action feedback when selecting another node.
  useEffect(() => {
    setActionMsg(null);
  }, [selectedNodeId]);

  // Auto-fit whenever topology changes cleanly.
  useEffect(() => {
    const el = containerRef.current;
    if (!el || layout.nodes.length === 0) return;
    const rect = el.getBoundingClientRect();
    if (rect.width > 0 && rect.height > 0) {
      setViewport(computeFitViewport(layout.width, layout.height, rect.width, rect.height));
    }
  }, [layout.width, layout.height, layout.nodes.length]);

  const selectedPositioned: PositionedNode | null = useMemo(() => {
    if (!selectedNodeId) return null;
    return layout.nodes.find((n) => n.node.id === selectedNodeId) ?? null;
  }, [layout.nodes, selectedNodeId]);

  const selectedAgent: AgentTelemetry | undefined = selectedPositioned
    ? agents[selectedPositioned.node.id]
    : undefined;

  const selectedNodeLogs = useMemo(() => {
    if (!selectedPositioned) return [];
    const nodeId = selectedPositioned.node.id.toLowerCase();
    const nodeIPs = new Set(selectedPositioned.node.interfaces.map((i) => i.ip.toLowerCase()));
    return logs
      .filter((entry) => {
        const ag = entry.agent_id.toLowerCase();
        return ag === nodeId || nodeIPs.has(ag);
      })
      .slice(-40);
  }, [logs, selectedPositioned]);

  const selectedNodeRecords = useMemo(() => {
    if (!selectedPositioned) return [];
    const nodeId = selectedPositioned.node.id.toLowerCase();
    const nodeIPs = new Set(selectedPositioned.node.interfaces.map((i) => i.ip.toLowerCase()));
    return records.filter((rec) => {
      const target = rec.target_host.toLowerCase();
      const src = (rec.source_agent_id ?? '').toLowerCase();
      return target === nodeId || nodeIPs.has(target) || src === nodeId;
    });
  }, [records, selectedPositioned]);

  function handleFitView() {
    const el = containerRef.current;
    if (!el) {
      setViewport({ x: 0, y: 0, scale: 1 });
      return;
    }
    const rect = el.getBoundingClientRect();
    setViewport(computeFitViewport(layout.width, layout.height, rect.width || 960, rect.height || 520));
  }

  function adjustZoom(delta: number) {
    setViewport((prev) => ({
      ...prev,
      scale: Math.max(0.35, Math.min(2.2, Number((prev.scale + delta).toFixed(2)))),
    }));
  }

  function handleWheel(ev: WheelEvent<SVGSVGElement>) {
    ev.preventDefault();
    const delta = ev.deltaY < 0 ? 0.1 : -0.1;
    adjustZoom(delta);
  }

  function handlePointerDown(ev: PointerEvent<SVGSVGElement>) {
    if (ev.button !== 0) return;
    const target = ev.target as Element;
    if (target.closest('[data-node-interactive="true"]')) {
      return;
    }
    setIsPanning(true);
    panOriginRef.current = {
      startX: ev.clientX,
      startY: ev.clientY,
      origX: viewport.x,
      origY: viewport.y,
    };
    ev.currentTarget.setPointerCapture?.(ev.pointerId);
  }

  function handlePointerMove(ev: PointerEvent<SVGSVGElement>) {
    const origin = panOriginRef.current;
    if (!isPanning || !origin) return;
    const nextX = origin.origX + (ev.clientX - origin.startX);
    const nextY = origin.origY + (ev.clientY - origin.startY);
    setViewport((prev) => ({
      ...prev,
      x: nextX,
      y: nextY,
    }));
  }

  function handlePointerUp(ev: PointerEvent<SVGSVGElement>) {
    if (!isPanning) return;
    setIsPanning(false);
    panOriginRef.current = null;
    ev.currentTarget.releasePointerCapture?.(ev.pointerId);
  }

  function handleNodeKeyDown(ev: KeyboardEvent<SVGGElement>, nodeId: string) {
    if (ev.key === 'Enter' || ev.key === ' ') {
      ev.preventDefault();
      setSelectedNodeId(nodeId);
    }
  }

  async function triggerAgentAction(action: C2ControlAction) {
    if (!selectedPositioned || !canControlC2) return;
    setBusyAction(action);
    setActionMsg(null);
    try {
      const nodeId = selectedPositioned.node.id;
      let targetTaskId: string | undefined;
      if (action === 'prioritize') {
        const agentTasks = Object.values(tasks).filter((t) => t.agent_id === nodeId);
        const queuedTask = agentTasks.find((t) => t.status === 'queued');
        const activeTask = agentTasks.find(
          (t) => t.status === 'running' || t.status === 'paused'
        );
        targetTaskId =
          queuedTask?.task_id ??
          activeTask?.task_id ??
          selectedNodeRecords[selectedNodeRecords.length - 1]?.task_id;
      }
      await onAgentControl(nodeId, action, targetTaskId);
      setActionMsg(`Dispatched ${action.toUpperCase()} to ${nodeId}`);
    } catch (err) {
      setActionMsg(err instanceof Error ? err.message : `Failed to dispatch ${action}`);
    } finally {
      setBusyAction(null);
    }
  }

  return (
    <section
      className={`panel topology-panel ${expanded ? 'topology-panel-expanded' : ''}`}
      aria-label="Interactive Network Topology Visualizer"
    >
      <div className="panel-header">
        <div className="panel-title-group">
          <Globe size={16} className="accent-cyan" aria-hidden="true" />
          <h2 className="panel-title">Network Topology Visualizer</h2>
          {topology && (
            <span className="panel-subtitle mono">
              {topology.networks.length} segments / {topology.nodes.length} nodes / {layout.edges.length}{' '}
              attack vectors
            </span>
          )}
        </div>

        <div className="topology-toolbar" role="toolbar" aria-label="Topology canvas controls">
          <div className="edge-legend" aria-label="Attack edge status legend">
            <span className="legend-item">
              <span className="legend-dot dot-undetected" />
              Undetected
            </span>
            <span className="legend-item">
              <span className="legend-dot dot-detected" />
              Detected
            </span>
            <span className="legend-item">
              <span className="legend-dot dot-triaged" />
              Triaged
            </span>
            <span className="legend-item">
              <span className="legend-dot dot-contained" />
              Contained
            </span>
          </div>
          <div className="zoom-controls">
            <button
              type="button"
              className="icon-btn"
              onClick={() => adjustZoom(-0.15)}
              aria-label="Zoom out"
              title="Zoom out"
            >
              <ZoomOut size={15} />
            </button>
            <span className="zoom-readout mono" aria-live="polite">
              {Math.round(viewport.scale * 100)}%
            </span>
            <button
              type="button"
              className="icon-btn"
              onClick={() => adjustZoom(0.15)}
              aria-label="Zoom in"
              title="Zoom in"
            >
              <ZoomIn size={15} />
            </button>
            <button
              type="button"
              className="icon-btn"
              onClick={handleFitView}
              aria-label="Fit topology to view"
              title="Fit to view"
            >
              <Maximize2 size={15} />
            </button>
            <button
              type="button"
              className="icon-btn"
              onClick={() => setViewport({ x: 0, y: 0, scale: 1 })}
              aria-label="Reset zoom and pan"
              title="Reset view"
            >
              <RotateCcw size={15} />
            </button>
          </div>
        </div>
      </div>

      <div className="topology-stage" ref={containerRef}>
        {!topology || layout.nodes.length === 0 ? (
          <div className="empty-state">
            <Server size={28} className="muted-icon" aria-hidden="true" />
            <p className="empty-title">No Topology Loaded</p>
            <p className="empty-body">
              Select an active range from the sidebar or deploy one via <code>meteor apply</code> to
              inspect isolated VLAN segments, live agents, and MITRE attack paths.
            </p>
          </div>
        ) : (
          <svg
            className={`topology-svg ${isPanning ? 'is-panning' : ''}`}
            role="img"
            aria-label={`Network topology for ${topology.metadata?.name ?? 'active range'}`}
            onWheel={handleWheel}
            onPointerDown={handlePointerDown}
            onPointerMove={handlePointerMove}
            onPointerUp={handlePointerUp}
            onPointerCancel={handlePointerUp}
          >
            <defs>
              <pattern id="meteor-grid" width="24" height="24" patternUnits="userSpaceOnUse">
                <circle cx="1" cy="1" r="1" fill="rgba(148, 163, 184, 0.14)" />
              </pattern>
              {(['undetected', 'detected', 'triaged', 'contained'] as const).map((status) => (
                <marker
                  key={status}
                  id={`arrow-${status}`}
                  viewBox="0 0 10 10"
                  refX="8"
                  refY="5"
                  markerWidth="6"
                  markerHeight="6"
                  orient="auto-start-reverse"
                >
                  <path d="M 0 1.5 L 8.5 5 L 0 8.5 z" fill={EDGE_COLOR[status]} />
                </marker>
              ))}
            </defs>

            <rect width="100%" height="100%" fill="url(#meteor-grid)" />

            <g transform={`translate(${viewport.x}, ${viewport.y}) scale(${viewport.scale})`}>
              {/* Network Segment Containers */}
              {layout.segments.map((seg) => {
                const isMgmt = Boolean(seg.network.management);
                return (
                  <g key={seg.network.name} className="svg-segment" data-testid={`segment-${seg.network.name}`}>
                    <rect
                      x={seg.x}
                      y={seg.y}
                      width={seg.width}
                      height={seg.height}
                      rx={10}
                      className={`segment-box ${isMgmt ? 'segment-mgmt' : 'segment-range'}`}
                    />
                    <rect
                      x={seg.x}
                      y={seg.y}
                      width={seg.width}
                      height={44}
                      rx={10}
                      className="segment-header-bg"
                    />
                    <text x={seg.x + 16} y={seg.y + 21} className="svg-seg-name">
                      {seg.network.name}
                    </text>
                    <text x={seg.x + 16} y={seg.y + 37} className="svg-seg-cidr mono">
                      {seg.network.cidr}
                    </text>

                    {/* 802.1Q VLAN badge */}
                    {seg.network.vlan_id !== undefined && (
                      <g transform={`translate(${seg.x + seg.width - 190}, ${seg.y + 11})`}>
                        <rect width={74} height={22} rx={4} className="svg-badge-vlan" />
                        <text x={37} y={14.5} textAnchor="middle" className="svg-badge-text-cyan mono">
                          VLAN {seg.network.vlan_id}
                        </text>
                      </g>
                    )}

                    {/* EGRESS: DENY shield badge */}
                    <g transform={`translate(${seg.x + seg.width - 108}, ${seg.y + 11})`}>
                      <rect width={96} height={22} rx={4} className="svg-badge-egress" />
                      <text x={48} y={14.5} textAnchor="middle" className="svg-badge-text-emerald mono">
                        EGRESS: {(seg.network.egress || 'deny').toUpperCase()}
                      </text>
                    </g>
                  </g>
                );
              })}

              {/* Animated MITRE Attack Edges */}
              {layout.edges.map((edge) => {
                const stroke = EDGE_COLOR[edge.status];
                return (
                  <g
                    key={edge.id}
                    className={`attack-edge attack-edge-${edge.status}`}
                    data-testid={`attack-edge-${edge.taskId}`}
                  >
                    <path
                      d={edge.path}
                      fill="none"
                      stroke={stroke}
                      strokeWidth={2.2}
                      strokeDasharray="6 4"
                      markerEnd={`url(#arrow-${edge.status})`}
                      className="attack-edge-path"
                    />
                    <g transform={`translate(${edge.labelX}, ${edge.labelY})`}>
                      <rect
                        x={-44}
                        y={-11}
                        width={88}
                        height={22}
                        rx={4}
                        fill="#0c121a"
                        stroke={stroke}
                        strokeWidth={1.2}
                      />
                      <text
                        x={0}
                        y={3.5}
                        textAnchor="middle"
                        fill={stroke}
                        className="svg-edge-label mono"
                      >
                        {edge.mitreId}
                      </text>
                    </g>
                  </g>
                );
              })}

              {/* Virtual Machine Nodes */}
              {layout.nodes.map((pn) => {
                const agent = agents[pn.node.id];
                const isBotCapable = pn.node.roles.some(
                  (r) => r.toLowerCase() === 'meteor-bot' || r.toLowerCase() === 'attacker'
                );
                const isOnline = agent ? agent.connected : false;
                const osKind = inferNodeOS(pn.node, agent?.os);
                const isSelected = selectedNodeId === pn.node.id;
                const cpuPct = Math.max(0, Math.min(100, agent?.cpu_pct ?? 0));
                const ramPct =
                  pn.node.ram_mb > 0 && agent
                    ? Math.max(0, Math.min(100, (agent.memory_mb / pn.node.ram_mb) * 100))
                    : 0;
                const visibleRoles = pn.node.roles.slice(0, 3);
                const extraRoles = Math.max(0, pn.node.roles.length - visibleRoles.length);

                return (
                  <g
                    key={pn.node.id}
                    transform={`translate(${pn.x}, ${pn.y})`}
                    data-node-interactive="true"
                    data-testid={`topo-node-${pn.node.id}`}
                    role="button"
                    tabIndex={0}
                    aria-label={`Inspect node ${pn.node.id}, ${osKind}, IP ${pn.primaryIP}, C2 ${isOnline ? 'online' : 'offline'}`}
                    className={`svg-node ${isSelected ? 'is-selected' : ''}`}
                    onClick={() => setSelectedNodeId(pn.node.id)}
                    onKeyDown={(e) => handleNodeKeyDown(e, pn.node.id)}
                  >
                    <rect
                      width={pn.width}
                      height={pn.height}
                      rx={8}
                      className={`node-card-bg ${isSelected ? 'node-card-selected' : ''}`}
                    />

                    {/* Top status stripe */}
                    <rect
                      x={0}
                      y={0}
                      width={pn.width}
                      height={4}
                      rx={2}
                      fill={isOnline ? '#10b981' : isBotCapable ? '#f43f5e' : '#38bdf8'}
                    />

                    {/* Node ID and OS Tag */}
                    <text x={12} y={24} className="svg-node-title">
                      {pn.node.id}
                    </text>
                    <rect x={pn.width - 54} y={11} width={44} height={16} rx={3} className="svg-os-pill" />
                    <text x={pn.width - 32} y={22} textAnchor="middle" className="svg-os-text mono">
                      {osKind === 'windows' ? 'WIN' : 'LNX'}
                    </text>

                    {/* IP + C2 Online/Offline indicator */}
                    <text x={12} y={42} className="svg-node-ip mono">
                      {pn.primaryIP}
                      {pn.secondarySegments.length > 0 ? ` (+${pn.secondarySegments.length} NIC)` : ''}
                    </text>

                    <g transform={`translate(${pn.width - 68}, 33)`}>
                      <circle
                        cx={6}
                        cy={5}
                        r={4}
                        className={isOnline ? 'c2-dot-online' : 'c2-dot-offline'}
                      />
                      <text x={14} y={8.5} className="svg-c2-label mono">
                        {isOnline ? 'ONLINE' : 'OFFLINE'}
                      </text>
                    </g>

                    {/* Role pills */}
                    <g transform="translate(12, 52)">
                      {visibleRoles.map((role, idx) => {
                        const chipWidth = 66;
                        const xOffset = idx * (chipWidth + 6);
                        return (
                          <g key={role} transform={`translate(${xOffset}, 0)`}>
                            <rect
                              width={chipWidth}
                              height={18}
                              rx={3}
                              className={`svg-role-pill ${roleColorClass(role)}`}
                            />
                            <text
                              x={chipWidth / 2}
                              y={12}
                              textAnchor="middle"
                              className="svg-role-text mono"
                            >
                              {role.length > 10 ? `${role.slice(0, 9)}..` : role}
                            </text>
                          </g>
                        );
                      })}
                      {extraRoles > 0 && (
                        <text x={210} y={12} className="svg-role-extra mono">
                          +{extraRoles}
                        </text>
                      )}
                    </g>

                    {/* CPU & RAM telemetry bars */}
                    <g transform="translate(12, 80)">
                      <text x={0} y={9} className="svg-metric-label mono">
                        CPU
                      </text>
                      <rect x={30} y={2} width={132} height={7} rx={3} className="svg-bar-track" />
                      <rect
                        x={30}
                        y={2}
                        width={Math.round((132 * cpuPct) / 100)}
                        height={7}
                        rx={3}
                        className="svg-bar-cpu"
                      />
                      <text x={pn.width - 24} y={9} textAnchor="end" className="svg-metric-val mono">
                        {cpuPct.toFixed(0)}%
                      </text>

                      <text x={0} y={26} className="svg-metric-label mono">
                        RAM
                      </text>
                      <rect x={30} y={19} width={132} height={7} rx={3} className="svg-bar-track" />
                      <rect
                        x={30}
                        y={19}
                        width={Math.round((132 * ramPct) / 100)}
                        height={7}
                        rx={3}
                        className="svg-bar-ram"
                      />
                      <text x={pn.width - 24} y={26} textAnchor="end" className="svg-metric-val mono">
                        {agent ? `${agent.memory_mb}M` : `${pn.node.ram_mb}M`}
                      </text>
                    </g>
                  </g>
                );
              })}
            </g>
          </svg>
        )}

        {/* Slide-over Node Inspector Drawer */}
        {selectedPositioned && (
          <aside
            className="node-drawer"
            role="dialog"
            aria-label={`Node Inspector: ${selectedPositioned.node.id}`}
            data-testid="node-inspector-drawer"
          >
            <div className="drawer-header">
              <div>
                <div className="drawer-title-row">
                  <Monitor size={16} className="accent-cyan" aria-hidden="true" />
                  <h3 className="drawer-title mono">{selectedPositioned.node.id}</h3>
                  <span
                    className={`badge ${selectedAgent?.connected ? 'badge-success' : 'badge-danger'}`}
                  >
                    {selectedAgent?.connected ? 'C2 ONLINE' : 'C2 OFFLINE'}
                  </span>
                </div>
                <p className="drawer-subtitle mono">
                  {selectedPositioned.node.image} ({inferNodeOS(selectedPositioned.node, selectedAgent?.os)})
                </p>
              </div>
              <button
                type="button"
                className="icon-btn"
                onClick={() => setSelectedNodeId(null)}
                aria-label="Close node inspector"
              >
                <X size={16} />
              </button>
            </div>

            <div className="drawer-body">
              <div className="drawer-section">
                <h4 className="drawer-section-title">Node Configuration</h4>
                <dl className="kv-grid mono">
                  <div>
                    <dt>Compute</dt>
                    <dd>
                      <Cpu size={12} aria-hidden="true" /> {selectedPositioned.node.vcpu} vCPU /{' '}
                      <HardDrive size={12} aria-hidden="true" /> {selectedPositioned.node.ram_mb} MB
                    </dd>
                  </div>
                  <div>
                    <dt>TPM 2.0</dt>
                    <dd>{selectedPositioned.node.tpm ? 'Enabled' : 'Disabled'}</dd>
                  </div>
                  {selectedPositioned.node.ad_domain && (
                    <div>
                      <dt>AD Domain</dt>
                      <dd>{selectedPositioned.node.ad_domain}</dd>
                    </div>
                  )}
                  <div>
                    <dt>Interfaces</dt>
                    <dd className="iface-list">
                      {selectedPositioned.node.interfaces.map((iface) => (
                        <span key={`${iface.network}-${iface.ip}`} className="iface-tag">
                          {iface.network}: {iface.ip}
                        </span>
                      ))}
                    </dd>
                  </div>
                  <div>
                    <dt>Roles</dt>
                    <dd className="role-list">
                      {selectedPositioned.node.roles.map((r) => (
                        <span key={r} className="badge badge-neutral">
                          {r}
                        </span>
                      ))}
                    </dd>
                  </div>
                </dl>
              </div>

              <div className="drawer-section">
                <h4 className="drawer-section-title">
                  <Activity size={13} aria-hidden="true" /> Live Telemetry
                </h4>
                {selectedAgent ? (
                  <div className="telemetry-stats mono">
                    <span>CPU: {selectedAgent.cpu_pct.toFixed(1)}%</span>
                    <span>MEM: {selectedAgent.memory_mb} MB</span>
                    <span>Workers: {selectedAgent.active_workers}</span>
                    <span>Queue: {selectedAgent.queue_depth}</span>
                    <span>Heartbeat: {formatTimestamp(selectedAgent.last_heartbeat)}</span>
                  </div>
                ) : (
                  <p className="muted-text">No meteor-bot heartbeat received for this node yet.</p>
                )}
              </div>

              <div className="drawer-section">
                <h4 className="drawer-section-title">
                  <Shield size={13} aria-hidden="true" /> Direct Agent C2 Actions
                </h4>
                {!canControlC2 && (
                  <p className="rbac-notice">
                    <ShieldOff size={13} aria-hidden="true" /> Operator or Admin role required for C2
                    control.
                  </p>
                )}
                <div className="drawer-actions">
                  <button
                    type="button"
                    className="btn btn-secondary btn-sm"
                    disabled={!canControlC2 || busyAction !== null}
                    onClick={() => triggerAgentAction('pause')}
                  >
                    <Pause size={13} /> Pause
                  </button>
                  <button
                    type="button"
                    className="btn btn-secondary btn-sm"
                    disabled={!canControlC2 || busyAction !== null}
                    onClick={() => triggerAgentAction('resume')}
                  >
                    <Play size={13} /> Resume
                  </button>
                  <button
                    type="button"
                    className="btn btn-secondary btn-sm"
                    disabled={!canControlC2 || busyAction !== null}
                    onClick={() => triggerAgentAction('prioritize')}
                  >
                    <ArrowUpCircle size={13} /> Prioritize
                  </button>
                  <button
                    type="button"
                    className="btn btn-danger btn-sm"
                    disabled={!canControlC2 || busyAction !== null}
                    onClick={() => triggerAgentAction('abort')}
                  >
                    <Square size={13} /> Abort
                  </button>
                </div>
                {actionMsg && (
                  <p className="action-feedback mono" role="status">
                    {actionMsg}
                  </p>
                )}
              </div>

              {selectedNodeRecords.length > 0 && (
                <div className="drawer-section">
                  <h4 className="drawer-section-title">Attack Vectors ({selectedNodeRecords.length})</h4>
                  <ul className="mini-record-list mono">
                    {selectedNodeRecords.map((rec) => {
                      const status = rec.contained_at
                        ? 'contained'
                        : rec.triaged_at
                          ? 'triaged'
                          : rec.alerted_at
                            ? 'detected'
                            : 'undetected';
                      return (
                        <li key={rec.task_id}>
                          <span>{rec.mitre_technique_id || rec.task_id}</span>
                          <span className={`status-tag status-${status}`}>
                            {EDGE_STATUS_LABEL[status]}
                          </span>
                        </li>
                      );
                    })}
                  </ul>
                </div>
              )}

              <div className="drawer-section">
                <h4 className="drawer-section-title">
                  <Terminal size={13} aria-hidden="true" /> Node Logs ({selectedNodeLogs.length})
                </h4>
                {selectedNodeLogs.length === 0 ? (
                  <p className="muted-text">No execution logs captured for this node.</p>
                ) : (
                  <div className="drawer-log-box mono">
                    {selectedNodeLogs.map((entry) => (
                      <div key={entry.id} className={`log-line log-${entry.stream}`}>
                        <span className="log-ts">{formatTimestamp(entry.timestamp)}</span>
                        <span className="log-stream">[{entry.stream}]</span>
                        <span className="log-text">{stripAnsi(entry.chunk)}</span>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            </div>
          </aside>
        )}
      </div>
    </section>
  );
}
