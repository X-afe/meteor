// SPDX-License-Identifier: MPL-2.0

import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import { AuthGate } from '../src/components/AuthGate';
import { C2Console } from '../src/components/C2Console';
import { PurpleScorecard } from '../src/components/PurpleScorecard';
import type {
  ActiveTask,
  AlertEventItem,
  ExecutionLogEntry,
  MTTDRecord,
  PurpleScorecardSummary,
} from '../src/types/meteor';
import { stripAnsi } from '../src/utils/format';
import { canAdmin, canOperate, canView, normalizeRole } from '../src/utils/rbac';

describe('RBAC permission guards', () => {
  it('enforces viewer / operator / admin permissions when authRequired is true', () => {
    expect(normalizeRole('ADMIN')).toBe('admin');
    expect(normalizeRole('operator')).toBe('operator');
    expect(normalizeRole('unknown')).toBe('viewer');

    expect(canView('viewer', true)).toBe(true);
    expect(canOperate('viewer', true)).toBe(false);
    expect(canAdmin('viewer', true)).toBe(false);

    expect(canView('operator', true)).toBe(true);
    expect(canOperate('operator', true)).toBe(true);
    expect(canAdmin('operator', true)).toBe(false);

    expect(canView('admin', true)).toBe(true);
    expect(canOperate('admin', true)).toBe(true);
    expect(canAdmin('admin', true)).toBe(true);

    // Local mode (auth disabled) permits operator/admin actions
    expect(canOperate(null, false)).toBe(true);
    expect(canAdmin(null, false)).toBe(true);
  });
});

describe('PurpleScorecard RBAC and inline triage/contain workflows', () => {
  const scorecard: PurpleScorecardSummary = {
    total_steps: 2,
    detected_steps: 1,
    triaged_steps: 0,
    contained_steps: 0,
    detection_rate_pct: 50,
    triage_rate_pct: 0,
    containment_rate_pct: 0,
    mean_mttd_sec: 4.2,
    mean_mttt_sec: 0,
    mean_mttc_sec: 0,
  };

  const records: MTTDRecord[] = [
    {
      range_id: 'rng-1',
      task_id: 'step-1',
      target_host: '192.168.10.10',
      mitre_technique_id: 'T1087.001',
      command_hash: '0123456789abcdef',
      started_at: '2026-12-20T12:00:00Z',
      alerted_at: '2026-12-20T12:00:04Z',
      mttd_sec: 4.2,
      siem_provider: 'elk',
    },
  ];

  const alerts: AlertEventItem[] = [
    {
      alert_id: 'a-1',
      provider: 'elk',
      timestamp: '2026-12-20T12:00:04Z',
      source_ip: '192.168.10.10',
      rule_id: 'elastic-99',
      description: 'Windows local account discovery',
      mitre_ids: ['T1087.001'],
    },
    {
      alert_id: 'a-2',
      provider: 'wazuh',
      timestamp: '2026-12-20T12:00:06Z',
      source_ip: '192.168.10.30',
      rule_id: '5710',
      description: 'Linux system info enumeration',
      mitre_ids: ['T1082'],
    },
  ];

  it('disables Triage and Contain actions for read-only viewers', () => {
    render(
      <PurpleScorecard
        scorecard={scorecard}
        records={records}
        alerts={alerts}
        currentUsername="bob"
        canRespond={false}
        onSubmitTriage={vi.fn(async () => {})}
        onSubmitContain={vi.fn(async () => {})}
      />
    );

    expect(screen.getByText('50.0%')).toBeInTheDocument();
    expect(screen.getAllByText('4.2s')).toHaveLength(2);
    expect(screen.getByText('Read-Only Viewer')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Triage task step-1' })).toBeDisabled();
    expect(screen.getByRole('button', { name: 'Contain task step-1' })).toBeDisabled();
  });

  it('allows operators to submit inline Triage and Contain forms and filters SIEM feed', async () => {
    const onSubmitTriage = vi.fn(async () => {});
    const onSubmitContain = vi.fn(async () => {});

    render(
      <PurpleScorecard
        scorecard={scorecard}
        records={records}
        alerts={alerts}
        currentUsername="alice"
        canRespond={true}
        onSubmitTriage={onSubmitTriage}
        onSubmitContain={onSubmitContain}
      />
    );

    // Inline triage submission
    fireEvent.click(screen.getByRole('button', { name: 'Triage task step-1' }));
    const notesInput = screen.getByPlaceholderText(/Validated Sysmon/i);
    fireEvent.change(notesInput, { target: { value: 'Confirmed net user execution' } });
    fireEvent.click(screen.getByRole('button', { name: 'Submit Triage' }));

    await waitFor(() => {
      expect(onSubmitTriage).toHaveBeenCalledWith({
        task_id: 'step-1',
        analyst: 'alice',
        notes: 'Confirmed net user execution',
      });
    });

    // Inline contain submission
    fireEvent.click(screen.getByRole('button', { name: 'Contain task step-1' }));
    const actionInput = screen.getByPlaceholderText(/host-isolated/i);
    fireEvent.change(actionInput, { target: { value: 'isolate-host' } });
    fireEvent.click(screen.getByRole('button', { name: 'Submit Contain' }));

    await waitFor(() => {
      expect(onSubmitContain).toHaveBeenCalledWith({
        task_id: 'step-1',
        analyst: 'alice',
        action: 'isolate-host',
      });
    });

    // Filter live SIEM alerts to Wazuh only
    fireEvent.click(screen.getByRole('button', { name: 'Wazuh' }));
    const feed = screen.getByTestId('siem-alert-feed');
    expect(feed).toHaveTextContent('Linux system info enumeration');
    expect(feed).not.toHaveTextContent('Windows local account discovery');
  });
});

describe('AuthGate and C2Console', () => {
  it('validates non-empty token and invokes onLogin in AuthGate', async () => {
    const onLogin = vi.fn(async () => {});
    render(
      <AuthGate storageMode="postgres" submitting={false} error={null} onLogin={onLogin} />
    );

    fireEvent.click(screen.getByRole('button', { name: /Authenticate Session/i }));
    expect(screen.getByRole('alert')).toHaveTextContent(/Enter a METEOR API bearer token/i);
    expect(onLogin).not.toHaveBeenCalled();

    fireEvent.change(screen.getByLabelText(/API Bearer Token/i), {
      target: { value: '  mtr_valid_token_123  ' },
    });
    fireEvent.click(screen.getByRole('button', { name: /Authenticate Session/i }));

    await waitFor(() => {
      expect(onLogin).toHaveBeenCalledWith('mtr_valid_token_123');
    });
  });

  it('strips ANSI sequences, searches logs, and requires confirmation for Global Kill Switch', async () => {
    expect(stripAnsi('\u001b[31mERROR:\u001b[0m access denied')).toBe('ERROR: access denied');

    const onGlobalControl = vi.fn(async () => {});
    const onTaskControl = vi.fn(async () => {});
    const tasks: Record<string, ActiveTask> = {
      'step-2': {
        task_id: 'step-2',
        agent_id: 'attacker-bot',
        mitre_technique_id: 'T1082',
        status: 'queued',
      },
    };
    const logs: ExecutionLogEntry[] = [
      {
        id: '1',
        range_id: 'rng-1',
        task_id: 'step-1',
        agent_id: 'target-win01',
        stream: 'stdout',
        chunk: '\u001b[32mwhoami: corp\\admin\u001b[0m',
        timestamp: '2026-12-20T12:00:00Z',
      },
      {
        id: '2',
        range_id: 'rng-1',
        task_id: 'step-2',
        agent_id: 'attacker-bot',
        stream: 'stderr',
        chunk: 'permission denied on /etc/shadow',
        timestamp: '2026-12-20T12:00:02Z',
      },
    ];

    render(
      <C2Console
        rangeId="rng-1"
        tasks={tasks}
        logs={logs}
        c2Paused={false}
        canControlC2={true}
        onGlobalControl={onGlobalControl}
        onTaskControl={onTaskControl}
      />
    );

    const terminal = screen.getByTestId('c2-log-terminal');
    expect(terminal).toHaveTextContent('whoami: corp\\admin');
    expect(terminal.textContent).not.toContain('\u001b[');

    // Search filters logs cleanly
    fireEvent.change(screen.getByLabelText('Search execution logs'), {
      target: { value: 'shadow' },
    });
    expect(terminal).toHaveTextContent('permission denied on /etc/shadow');
    expect(terminal).not.toHaveTextContent('whoami: corp\\admin');

    // Per-task prioritize
    fireEvent.click(screen.getByRole('button', { name: /Prioritize/i }));
    await waitFor(() => {
      expect(onTaskControl).toHaveBeenCalledWith('attacker-bot', 'prioritize', 'step-2');
      expect(screen.getByRole('status')).toHaveTextContent(/Dispatched PRIORITIZE/i);
    });

    // Global kill switch opens modal before dispatch
    fireEvent.click(screen.getByRole('button', { name: /Global Kill Switch/i }));
    expect(onGlobalControl).not.toHaveBeenCalled();
    fireEvent.click(screen.getByRole('button', { name: /Confirm Kill Switch/i }));
    await waitFor(() => {
      expect(onGlobalControl).toHaveBeenCalledWith('kill_switch');
    });
  });
});
