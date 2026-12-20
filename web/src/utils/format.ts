// SPDX-License-Identifier: MPL-2.0

import type { NodeSpec, SIEMProvider } from '../types/meteor';

// Strip ANSI CSI / OSC / SGR terminal escape sequences so streamed agent logs stay clean and readable.
// eslint-disable-next-line no-control-regex
const ANSI_ESCAPE_RE = /(?:\u001B\[[0-?]*[ -/]*[@-~]|\u001B\][^\u0007\u001B]*(?:\u0007|\u001B\\)|\u001B[@-Z\\-_])/g;

export function stripAnsi(input: string): string {
  return input.replace(ANSI_ESCAPE_RE, '');
}

export function formatDurationSec(seconds: number | null | undefined): string {
  if (seconds === null || seconds === undefined || !Number.isFinite(seconds) || seconds < 0) {
    return '-';
  }
  if (seconds === 0) {
    return '0.0s';
  }
  if (seconds < 1) {
    return `${Math.round(seconds * 1000)}ms`;
  }
  if (seconds < 60) {
    return `${seconds.toFixed(1)}s`;
  }
  const mins = Math.floor(seconds / 60);
  const rem = seconds % 60;
  if (mins < 60) {
    return `${mins}m ${Math.round(rem)}s`;
  }
  const hours = Math.floor(mins / 60);
  const remMins = mins % 60;
  return `${hours}h ${remMins}m`;
}

export function formatPercent(value: number | null | undefined): string {
  if (value === null || value === undefined || !Number.isFinite(value)) {
    return '0.0%';
  }
  return `${Math.max(0, Math.min(100, value)).toFixed(1)}%`;
}

export function formatTimestamp(ts: string | null | undefined): string {
  if (!ts) return '-';
  const d = new Date(ts);
  if (Number.isNaN(d.getTime())) return ts;
  return d.toISOString().slice(11, 19) + 'Z';
}

export function shortHash(hash: string | null | undefined, length = 12): string {
  if (!hash) return '-';
  const clean = hash.trim();
  if (clean.length <= length) return clean;
  return clean.slice(0, length);
}

export function inferNodeOS(node: Pick<NodeSpec, 'image' | 'roles' | 'ad_domain'>, agentOS?: string): 'windows' | 'linux' {
  const hint = `${agentOS ?? ''} ${node.image} ${node.roles.join(' ')}`.toLowerCase();
  if (
    node.ad_domain ||
    hint.includes('win') ||
    hint.includes('ad-dc') ||
    hint.includes('sysmon') ||
    hint.includes('server-20') ||
    hint.includes('windows')
  ) {
    return 'windows';
  }
  return 'linux';
}

export function formatSIEMProvider(provider: SIEMProvider | undefined): 'Wazuh' | 'ELK' | 'Custom' {
  const norm = (provider ?? '').trim().toLowerCase();
  if (norm === 'wazuh') return 'Wazuh';
  if (norm === 'elk' || norm === 'elastic' || norm === 'elasticsearch' || norm === 'kibana') return 'ELK';
  return 'Custom';
}

export function diffSeconds(startISO?: string | null, endISO?: string | null): number | null {
  if (!startISO || !endISO) return null;
  const start = Date.parse(startISO);
  const end = Date.parse(endISO);
  if (Number.isNaN(start) || Number.isNaN(end)) return null;
  return Math.max(0, (end - start) / 1000);
}
