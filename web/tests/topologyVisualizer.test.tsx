// SPDX-License-Identifier: MPL-2.0

import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import { TopologyVisualizer } from '../src/components/TopologyVisualizer';
import type { AgentTelemetry, ExecutionLogEntry, MTTDRecord, Topology } from '../src/types/meteor';
import { computeFitViewport, computeTopologyLayout } from '../src/utils/topologyLayout';

const SAMPLE_TOPOLOGY: Topology = {
  apiVersion: 'meteor.x-afe.org/v1alpha1',
  kind: 'Topology',
  metadata: { name: 'three-node-wazuh-lab', license: 'MIT' },
  networks: [
    { name: 'mgmt-net', cidr: '10.250.0.0/24', management: true, egress: 'deny' },
    { name: 'corp-vlan10', cidr: '192.168.10.0/24', vlan_id: 10, egress: 'deny' },
  ],
  nodes: [
    {
      id: 'target-win01',
      image: 'win2022-base',
      vcpu: 2,
      ram_mb: 4096,
      interfaces: [
        { network: 'mgmt-net', ip: '10.250.0.10' },
        { network: 'corp-vlan10', ip: '192.168.10.10' },
      ],
      roles: ['target', 'sysmon', 'wazuh-agent', 'meteor-bot'],
    },
    {
      id: 'siem-wazuh',
      image: 'ubuntu-24.04-base',
      vcpu: 4,
      ram_mb: 8192,
      interfaces: [
        { network: 'mgmt-net', ip: '10.250.0.20' },
        { network: 'corp-vlan10', ip: '192.168.10.20' },
      ],
      roles: ['siem-wazuh'],
    },
    {
      id: 'attacker-bot',
      image: 'ubuntu-24.04-base',
      vcpu: 1,
      ram_mb: 1024,
      interfaces: [
        { network: 'mgmt-net', ip: '10.250.0.30' },
        { network: 'corp-vlan10', ip: '192.168.10.30' },
      ],
      roles: ['attacker', 'meteor-bot'],
    },
  ],
  telemetry: { provider: 'wazuh', webhook_port: 8443 },
};

const SAMPLE_RECORDS: MTTDRecord[] = [
  {
    range_id: 'rng-1',
    task_id: 'win-discovery',
    target_host: '192.168.10.10',
    mitre_technique_id: 'T1087.001',
    command_hash: 'aaaa1111bbbb2222',
    started_at: '2026-12-20T12:00:00Z',
    alerted_at: '2026-12-20T12:00:05Z',
    source_agent_id: 'attacker-bot',
  },
  {
    range_id: 'rng-1',
    task_id: 'lin-sysinfo',
    target_host: '192.168.10.30',
    mitre_technique_id: 'T1082',
    command_hash: 'cccc3333dddd4444',
    started_at: '2026-12-20T12:01:00Z',
    source_agent_id: 'attacker-bot',
  },
];

const SAMPLE_AGENTS: Record<string, AgentTelemetry> = {
  'target-win01': {
    agent_id: 'target-win01',
    connected: true,
    cpu_pct: 31.2,
    memory_mb: 2048,
    active_workers: 1,
    queue_depth: 0,
    last_heartbeat: '2026-12-20T12:01:05Z',
  },
  'attacker-bot': {
    agent_id: 'attacker-bot',
    connected: false,
    cpu_pct: 5,
    memory_mb: 256,
    active_workers: 0,
    queue_depth: 0,
  },
};

const SAMPLE_LOGS: ExecutionLogEntry[] = [
  {
    id: 'l-1',
    range_id: 'rng-1',
    task_id: 'win-discovery',
    agent_id: 'target-win01',
    stream: 'stdout',
    chunk: 'User accounts for \\\\TARGET-WIN01',
    timestamp: '2026-12-20T12:00:02Z',
  },
];

describe('computeTopologyLayout math', () => {
  it('places multi-homed nodes into non-management segments first and builds MITRE attack edges', () => {
    const layout = computeTopologyLayout(SAMPLE_TOPOLOGY, SAMPLE_RECORDS, SAMPLE_AGENTS);

    expect(layout.segments).toHaveLength(2);
    expect(layout.nodes).toHaveLength(3);

    const winNode = layout.nodes.find((n) => n.node.id === 'target-win01');
    expect(winNode?.primarySegment).toBe('corp-vlan10');
    expect(winNode?.primaryIP).toBe('192.168.10.10');
    expect(winNode?.secondarySegments).toEqual(['mgmt-net']);

    expect(layout.edges).toHaveLength(2);
    const crossEdge = layout.edges.find((e) => e.taskId === 'win-discovery');
    expect(crossEdge).toMatchObject({
      sourceNodeId: 'attacker-bot',
      targetNodeId: 'target-win01',
      mitreId: 'T1087.001',
      status: 'detected',
      selfLoop: false,
    });
    expect(crossEdge?.path.startsWith('M ')).toBe(true);

    const selfEdge = layout.edges.find((e) => e.taskId === 'lin-sysinfo');
    expect(selfEdge).toMatchObject({
      sourceNodeId: 'attacker-bot',
      targetNodeId: 'attacker-bot',
      mitreId: 'T1082',
      status: 'undetected',
      selfLoop: true,
    });
  });

  it('computes bounded fit viewport transform', () => {
    const fit = computeFitViewport(1200, 600, 800, 500);
    expect(fit.scale).toBeGreaterThanOrEqual(0.45);
    expect(fit.scale).toBeLessThanOrEqual(1.25);
    expect(Number.isFinite(fit.x)).toBe(true);
    expect(Number.isFinite(fit.y)).toBe(true);
  });
});

describe('TopologyVisualizer component', () => {
  it('renders VLAN segments, EGRESS: DENY, nodes, MITRE attack edges, and opens Node Inspector drawer', async () => {
    const onAgentControl = vi.fn(async () => {});
    render(
      <TopologyVisualizer
        topology={SAMPLE_TOPOLOGY}
        agents={SAMPLE_AGENTS}
        records={SAMPLE_RECORDS}
        logs={SAMPLE_LOGS}
        canControlC2={true}
        onAgentControl={onAgentControl}
      />
    );

    expect(screen.getByText('corp-vlan10')).toBeInTheDocument();
    expect(screen.getByText('192.168.10.0/24')).toBeInTheDocument();
    expect(screen.getByText('VLAN 10')).toBeInTheDocument();
    expect(screen.getAllByText('EGRESS: DENY').length).toBeGreaterThanOrEqual(2);
    expect(screen.getByText('T1087.001')).toBeInTheDocument();
    expect(screen.getByText('T1082')).toBeInTheDocument();

    // Click target-win01 node to open inspector drawer
    fireEvent.click(screen.getByTestId('topo-node-target-win01'));
    const drawer = screen.getByTestId('node-inspector-drawer');
    expect(drawer).toBeInTheDocument();
    expect(drawer).toHaveTextContent('win2022-base');
    expect(drawer).toHaveTextContent('C2 ONLINE');
    expect(drawer).toHaveTextContent('User accounts for');

    // Trigger per-agent Pause control from inspector
    fireEvent.click(screen.getByRole('button', { name: /Pause/i }));
    await waitFor(() => {
      expect(onAgentControl).toHaveBeenCalledWith('target-win01', 'pause', undefined);
      expect(screen.getByRole('status')).toHaveTextContent(/Dispatched PAUSE/i);
    });
  });

  it('disables per-agent C2 controls when viewer lacks operator permission', () => {
    render(
      <TopologyVisualizer
        topology={SAMPLE_TOPOLOGY}
        agents={SAMPLE_AGENTS}
        records={SAMPLE_RECORDS}
        logs={SAMPLE_LOGS}
        canControlC2={false}
        onAgentControl={vi.fn(async () => {})}
      />
    );

    fireEvent.click(screen.getByTestId('topo-node-target-win01'));
    expect(screen.getByRole('button', { name: /Pause/i })).toBeDisabled();
    expect(screen.getByRole('button', { name: /Abort/i })).toBeDisabled();
    expect(screen.getByText(/Operator or Admin role required/i)).toBeInTheDocument();
  });
});
