// SPDX-License-Identifier: MPL-2.0

import type {
  AgentTelemetry,
  MTTDRecord,
  NetworkSpec,
  NodeSpec,
  Topology,
} from '../types/meteor';

export interface PositionedSegment {
  network: NetworkSpec;
  x: number;
  y: number;
  width: number;
  height: number;
  nodeIds: string[];
}

export interface PositionedNode {
  node: NodeSpec;
  primarySegment: string;
  secondarySegments: string[];
  x: number;
  y: number;
  width: number;
  height: number;
  primaryIP: string;
}

export type AttackEdgeStatus = 'undetected' | 'detected' | 'triaged' | 'contained';

export interface AttackEdge {
  id: string;
  taskId: string;
  sourceNodeId: string;
  targetNodeId: string;
  mitreId: string;
  status: AttackEdgeStatus;
  path: string;
  labelX: number;
  labelY: number;
  selfLoop: boolean;
}

export interface TopologyLayout {
  segments: PositionedSegment[];
  nodes: PositionedNode[];
  edges: AttackEdge[];
  width: number;
  height: number;
}

export const LAYOUT_CONSTANTS = {
  PADDING_X: 40,
  PADDING_Y: 36,
  SEGMENT_GAP_X: 44,
  SEGMENT_GAP_Y: 40,
  SEGMENT_HEADER_HEIGHT: 52,
  SEGMENT_INNER_PADDING_X: 20,
  SEGMENT_INNER_PADDING_Y: 18,
  NODE_WIDTH: 236,
  NODE_HEIGHT: 122,
  NODE_GAP_X: 22,
  NODE_GAP_Y: 22,
  MAX_NODES_PER_ROW: 2,
  MAX_SEGMENTS_PER_ROW: 2,
} as const;

export function getRecordEdgeStatus(record: MTTDRecord): AttackEdgeStatus {
  if (record.contained_at) return 'contained';
  if (record.triaged_at) return 'triaged';
  if (record.alerted_at) return 'detected';
  return 'undetected';
}

function choosePrimaryNetwork(node: NodeSpec, networks: NetworkSpec[]): string {
  const networkMap = new Map(networks.map((n) => [n.name, n]));
  const nonMgmt = node.interfaces.find((iface) => {
    const net = networkMap.get(iface.network);
    return net && !net.management;
  });
  if (nonMgmt) return nonMgmt.network;
  if (node.interfaces.length > 0) return node.interfaces[0].network;
  return networks[0]?.name ?? 'unassigned';
}

function resolveNodeByHostOrId(
  hostOrId: string,
  nodes: NodeSpec[]
): NodeSpec | undefined {
  const needle = hostOrId.trim().toLowerCase();
  if (!needle) return undefined;
  return nodes.find((node) => {
    if (node.id.toLowerCase() === needle) return true;
    return node.interfaces.some((iface) => iface.ip.toLowerCase() === needle);
  });
}

function findDefaultAttackerNode(nodes: NodeSpec[], excludeId?: string): NodeSpec | undefined {
  const explicitAttacker = nodes.find(
    (n) => n.id !== excludeId && n.roles.some((r) => r.toLowerCase() === 'attacker')
  );
  if (explicitAttacker) return explicitAttacker;

  const anyBot = nodes.find(
    (n) => n.id !== excludeId && n.roles.some((r) => r.toLowerCase() === 'meteor-bot')
  );
  if (anyBot) return anyBot;

  return nodes.find((n) => n.id !== excludeId);
}

export function computeTopologyLayout(
  topology: Topology | null,
  records: MTTDRecord[],
  _agents?: Record<string, AgentTelemetry>
): TopologyLayout {
  if (!topology || (topology.networks.length === 0 && topology.nodes.length === 0)) {
    return {
      segments: [],
      nodes: [],
      edges: [],
      width: 960,
      height: 520,
    };
  }

  const networks: NetworkSpec[] =
    topology.networks.length > 0
      ? topology.networks
      : [{ name: 'isolated-net', cidr: '0.0.0.0/0', egress: 'deny' }];

  const segmentBuckets = new Map<string, NodeSpec[]>();
  for (const net of networks) {
    segmentBuckets.set(net.name, []);
  }

  const nodePrimaryMap = new Map<string, string>();
  for (const node of topology.nodes) {
    const primary = choosePrimaryNetwork(node, networks);
    nodePrimaryMap.set(node.id, primary);
    const list = segmentBuckets.get(primary);
    if (list) {
      list.push(node);
    } else {
      segmentBuckets.set(primary, [node]);
    }
  }

  // Sort segments so non-management range segments appear first alongside management segments cleanly.
  const orderedNetworks = [...networks].sort((a, b) => {
    const aNodes = segmentBuckets.get(a.name)?.length ?? 0;
    const bNodes = segmentBuckets.get(b.name)?.length ?? 0;
    if (aNodes !== bNodes) return bNodes - aNodes;
    if (Boolean(a.management) !== Boolean(b.management)) {
      return a.management ? 1 : -1;
    }
    return a.name.localeCompare(b.name);
  });

  // Compute each segment's intrinsic dimensions first.
  const segDims = orderedNetworks.map((net) => {
    const bucket = segmentBuckets.get(net.name) ?? [];
    const cols = Math.max(1, Math.min(LAYOUT_CONSTANTS.MAX_NODES_PER_ROW, bucket.length));
    const rows = Math.max(1, Math.ceil(bucket.length / cols));
    const width =
      LAYOUT_CONSTANTS.SEGMENT_INNER_PADDING_X * 2 +
      cols * LAYOUT_CONSTANTS.NODE_WIDTH +
      Math.max(0, cols - 1) * LAYOUT_CONSTANTS.NODE_GAP_X;
    const height =
      LAYOUT_CONSTANTS.SEGMENT_HEADER_HEIGHT +
      LAYOUT_CONSTANTS.SEGMENT_INNER_PADDING_Y * 2 +
      rows * LAYOUT_CONSTANTS.NODE_HEIGHT +
      Math.max(0, rows - 1) * LAYOUT_CONSTANTS.NODE_GAP_Y;
    return { net, bucket, cols, rows, width: Math.max(width, 320), height };
  });

  const segments: PositionedSegment[] = [];
  const positionedNodes: PositionedNode[] = [];
  const nodeById = new Map<string, PositionedNode>();

  let cursorY = LAYOUT_CONSTANTS.PADDING_Y;
  let maxCanvasWidth = 0;

  for (let i = 0; i < segDims.length; i += LAYOUT_CONSTANTS.MAX_SEGMENTS_PER_ROW) {
    const rowSlice = segDims.slice(i, i + LAYOUT_CONSTANTS.MAX_SEGMENTS_PER_ROW);
    const rowHeight = Math.max(...rowSlice.map((s) => s.height));
    let cursorX = LAYOUT_CONSTANTS.PADDING_X;

    for (const item of rowSlice) {
      const segX = cursorX;
      const segY = cursorY;

      segments.push({
        network: item.net,
        x: segX,
        y: segY,
        width: item.width,
        height: rowHeight,
        nodeIds: item.bucket.map((n) => n.id),
      });

      item.bucket.forEach((node, idx) => {
        const col = idx % item.cols;
        const row = Math.floor(idx / item.cols);
        const nx =
          segX +
          LAYOUT_CONSTANTS.SEGMENT_INNER_PADDING_X +
          col * (LAYOUT_CONSTANTS.NODE_WIDTH + LAYOUT_CONSTANTS.NODE_GAP_X);
        const ny =
          segY +
          LAYOUT_CONSTANTS.SEGMENT_HEADER_HEIGHT +
          LAYOUT_CONSTANTS.SEGMENT_INNER_PADDING_Y +
          row * (LAYOUT_CONSTANTS.NODE_HEIGHT + LAYOUT_CONSTANTS.NODE_GAP_Y);

        const primaryIface =
          node.interfaces.find((iface) => iface.network === item.net.name) ?? node.interfaces[0];
        const secondarySegments = node.interfaces
          .map((iface) => iface.network)
          .filter((name) => name !== item.net.name);

        const positioned: PositionedNode = {
          node,
          primarySegment: item.net.name,
          secondarySegments,
          x: nx,
          y: ny,
          width: LAYOUT_CONSTANTS.NODE_WIDTH,
          height: LAYOUT_CONSTANTS.NODE_HEIGHT,
          primaryIP: primaryIface?.ip ?? '0.0.0.0',
        };
        positionedNodes.push(positioned);
        nodeById.set(node.id, positioned);
      });

      cursorX += item.width + LAYOUT_CONSTANTS.SEGMENT_GAP_X;
    }

    maxCanvasWidth = Math.max(
      maxCanvasWidth,
      cursorX - LAYOUT_CONSTANTS.SEGMENT_GAP_X + LAYOUT_CONSTANTS.PADDING_X
    );
    cursorY += rowHeight + LAYOUT_CONSTANTS.SEGMENT_GAP_Y;
  }

  const totalHeight = Math.max(
    460,
    cursorY - LAYOUT_CONSTANTS.SEGMENT_GAP_Y + LAYOUT_CONSTANTS.PADDING_Y
  );
  const totalWidth = Math.max(880, maxCanvasWidth);

  // Build animated MITRE attack edges from active/correlated records.
  const edges: AttackEdge[] = [];
  const pairCount = new Map<string, number>();

  for (const rec of records) {
    const targetSpec = resolveNodeByHostOrId(rec.target_host, topology.nodes);
    if (!targetSpec) continue;

    const explicitSource = rec.source_agent_id
      ? resolveNodeByHostOrId(rec.source_agent_id, topology.nodes)
      : undefined;
    const sourceSpec =
      explicitSource ?? findDefaultAttackerNode(topology.nodes, targetSpec.id) ?? targetSpec;

    const src = nodeById.get(sourceSpec.id);
    const dst = nodeById.get(targetSpec.id);
    if (!src || !dst) continue;

    const pairKey = `${src.node.id}->${dst.node.id}`;
    const index = pairCount.get(pairKey) ?? 0;
    pairCount.set(pairKey, index + 1);

    const status = getRecordEdgeStatus(rec);

    if (src.node.id === dst.node.id) {
      // Self-execution technique (e.g., local discovery executed directly by meteor-bot on node).
      const startX = src.x + src.width - 28;
      const startY = src.y + 8;
      const loopOffset = 34 + index * 22;
      const path = `M ${startX} ${startY} C ${startX + loopOffset} ${startY - loopOffset}, ${startX - 42} ${startY - loopOffset}, ${startX - 46} ${startY}`;
      edges.push({
        id: `${rec.task_id}-${index}`,
        taskId: rec.task_id,
        sourceNodeId: src.node.id,
        targetNodeId: dst.node.id,
        mitreId: rec.mitre_technique_id || 'ART',
        status,
        path,
        labelX: startX - 18,
        labelY: startY - loopOffset + 6,
        selfLoop: true,
      });
      continue;
    }

    const sx = src.x + src.width / 2;
    const sy = src.y + src.height / 2;
    const dx = dst.x + dst.width / 2;
    const dy = dst.y + dst.height / 2;

    const midX = (sx + dx) / 2;
    const midY = (sy + dy) / 2;
    const vecX = dx - sx;
    const vecY = dy - sy;
    const len = Math.hypot(vecX, vecY) || 1;
    // Curve perpendicular to the line so multiple techniques between the same pair do not overlap.
    const spread = (index % 2 === 0 ? 1 : -1) * (36 + Math.floor(index / 2) * 28);
    const ctrlX = midX - (vecY / len) * spread;
    const ctrlY = midY + (vecX / len) * spread;

    const path = `M ${sx} ${sy} Q ${ctrlX} ${ctrlY} ${dx} ${dy}`;
    // Point at t = 0.5 on quadratic Bezier:
    const labelX = 0.25 * sx + 0.5 * ctrlX + 0.25 * dx;
    const labelY = 0.25 * sy + 0.5 * ctrlY + 0.25 * dy;

    edges.push({
      id: `${rec.task_id}-${index}`,
      taskId: rec.task_id,
      sourceNodeId: src.node.id,
      targetNodeId: dst.node.id,
      mitreId: rec.mitre_technique_id || 'ART',
      status,
      path,
      labelX,
      labelY,
      selfLoop: false,
    });
  }

  return {
    segments,
    nodes: positionedNodes,
    edges,
    width: totalWidth,
    height: totalHeight,
  };
}

export function computeFitViewport(
  layoutWidth: number,
  layoutHeight: number,
  containerWidth: number,
  containerHeight: number
): { scale: number; x: number; y: number } {
  if (layoutWidth <= 0 || layoutHeight <= 0 || containerWidth <= 0 || containerHeight <= 0) {
    return { scale: 1, x: 0, y: 0 };
  }
  const margin = 24;
  const scaleX = (containerWidth - margin) / layoutWidth;
  const scaleY = (containerHeight - margin) / layoutHeight;
  const scale = Math.max(0.45, Math.min(1.25, Math.min(scaleX, scaleY)));
  const x = (containerWidth - layoutWidth * scale) / 2;
  const y = (containerHeight - layoutHeight * scale) / 2;
  return { scale, x, y };
}
