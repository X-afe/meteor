// SPDX-License-Identifier: MPL-2.0

import { useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertOctagon,
  ArrowUpCircle,
  Layers,
  Lock,
  Pause,
  Play,
  RefreshCw,
  Search,
  Square,
  Terminal,
  X,
} from 'lucide-react';
import type {
  ActiveTask,
  C2ControlAction,
  ExecutionLogEntry,
  RangeSummary,
} from '../types/meteor';
import { formatTimestamp, stripAnsi } from '../utils/format';

export interface RangeSidebarProps {
  ranges: RangeSummary[];
  selectedRangeId: string | null;
  loading: boolean;
  onSelectRange: (rangeId: string) => void;
  onRefresh: () => void;
}

export function RangeSidebar({
  ranges,
  selectedRangeId,
  loading,
  onSelectRange,
  onRefresh,
}: RangeSidebarProps) {
  return (
    <aside className="range-sidebar" aria-label="Cyber Ranges">
      <div className="sidebar-header">
        <div className="panel-title-group">
          <Layers size={15} className="accent-cyan" aria-hidden="true" />
          <h2 className="sidebar-title">Ranges</h2>
          <span className="badge badge-neutral mono">{ranges.length}</span>
        </div>
        <button
          type="button"
          className="icon-btn"
          onClick={onRefresh}
          disabled={loading}
          aria-label="Refresh ranges"
          title="Refresh ranges"
        >
          <RefreshCw size={14} className={loading ? 'spin' : undefined} />
        </button>
      </div>

      {ranges.length === 0 ? (
        <div className="sidebar-empty">
          <p className="muted-text">No deployed ranges found.</p>
          <p className="sidebar-hint">
            Deploy a topology with <code>meteor apply</code> to populate active ranges.
          </p>
        </div>
      ) : (
        <ul className="range-list" role="listbox" aria-label="Available cyber ranges">
          {ranges.map((r) => {
            const active = r.range_id === selectedRangeId;
            const statusNorm = r.status.toLowerCase();
            const statusClass =
              statusNorm === 'running' || statusNorm === 'active'
                ? 'badge-success'
                : statusNorm === 'paused' || statusNorm === 'provisioning'
                  ? 'badge-warning'
                  : 'badge-neutral';
            return (
              <li key={r.range_id}>
                <button
                  type="button"
                  role="option"
                  aria-selected={active}
                  className={`range-item ${active ? 'is-selected' : ''}`}
                  onClick={() => onSelectRange(r.range_id)}
                >
                  <div className="range-item-top">
                    <span className="range-name">{r.name || r.range_id}</span>
                    <span className={`badge ${statusClass}`}>{r.status}</span>
                  </div>
                  <div className="range-item-meta mono">
                    <span>{r.range_id}</span>
                    {r.node_count !== undefined && <span>{r.node_count} nodes</span>}
                  </div>
                </button>
              </li>
            );
          })}
        </ul>
      )}
    </aside>
  );
}

export interface C2ConsoleProps {
  rangeId: string | null;
  tasks: Record<string, ActiveTask>;
  logs: ExecutionLogEntry[];
  c2Paused: boolean;
  canControlC2: boolean;
  onGlobalControl: (action: C2ControlAction) => Promise<void>;
  onTaskControl: (agentId: string, action: C2ControlAction, taskId: string) => Promise<void>;
}

export function C2Console({
  rangeId,
  tasks,
  logs,
  c2Paused,
  canControlC2,
  onGlobalControl,
  onTaskControl,
}: C2ConsoleProps) {
  const [searchQuery, setSearchQuery] = useState('');
  const [streamFilter, setStreamFilter] = useState<'all' | 'stdout' | 'stderr' | 'system'>('all');
  const [agentFilter, setAgentFilter] = useState<string>('all');
  const [autoScroll, setAutoScroll] = useState(true);
  const [busyCmd, setBusyCmd] = useState<string | null>(null);
  const [controlFeedback, setControlFeedback] = useState<string | null>(null);
  const [confirmKillOpen, setConfirmKillOpen] = useState(false);

  const logScrollRef = useRef<HTMLDivElement | null>(null);

  // Reset range-scoped filters, feedback, and kill-switch confirmation on range switch.
  useEffect(() => {
    setAgentFilter('all');
    setSearchQuery('');
    setStreamFilter('all');
    setControlFeedback(null);
    setConfirmKillOpen(false);
    setBusyCmd(null);
  }, [rangeId]);

  const taskList = useMemo(() => {
    const order: Record<ActiveTask['status'], number> = {
      running: 0,
      queued: 1,
      paused: 2,
      failed: 3,
      aborted: 4,
      completed: 5,
    };
    return Object.values(tasks).sort((a, b) => {
      if (order[a.status] !== order[b.status]) return order[a.status] - order[b.status];
      return (b.started_at ?? '').localeCompare(a.started_at ?? '');
    });
  }, [tasks]);

  const distinctAgents = useMemo(() => {
    const set = new Set<string>();
    for (const l of logs) {
      if (l.agent_id) set.add(l.agent_id);
    }
    return Array.from(set).sort();
  }, [logs]);

  const filteredLogs = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return logs.filter((entry) => {
      if (streamFilter !== 'all' && entry.stream.toLowerCase() !== streamFilter) {
        return false;
      }
      if (agentFilter !== 'all' && entry.agent_id !== agentFilter) {
        return false;
      }
      if (!q) return true;
      const cleanChunk = stripAnsi(entry.chunk).toLowerCase();
      return (
        cleanChunk.includes(q) ||
        entry.task_id.toLowerCase().includes(q) ||
        entry.agent_id.toLowerCase().includes(q)
      );
    });
  }, [logs, searchQuery, streamFilter, agentFilter]);

  useEffect(() => {
    if (!autoScroll || !logScrollRef.current) return;
    logScrollRef.current.scrollTop = logScrollRef.current.scrollHeight;
  }, [filteredLogs.length, autoScroll]);

  async function runGlobal(action: C2ControlAction) {
    if (!canControlC2 || !rangeId) return;
    setBusyCmd(action);
    setControlFeedback(null);
    try {
      await onGlobalControl(action);
      setControlFeedback(`Global ${action.replace('_', ' ').toUpperCase()} dispatched.`);
    } catch (err) {
      setControlFeedback(err instanceof Error ? err.message : `Failed to run ${action}`);
    } finally {
      setBusyCmd(null);
      setConfirmKillOpen(false);
    }
  }

  async function runTask(task: ActiveTask, action: C2ControlAction) {
    if (!canControlC2 || !rangeId) return;
    setBusyCmd(`${action}-${task.task_id}`);
    setControlFeedback(null);
    try {
      await onTaskControl(task.agent_id, action, task.task_id);
      setControlFeedback(`Dispatched ${action.toUpperCase()} for task ${task.task_id}.`);
    } catch (err) {
      setControlFeedback(err instanceof Error ? err.message : `Failed task ${action}`);
    } finally {
      setBusyCmd(null);
    }
  }

  return (
    <section className="panel c2-panel" aria-label="Live C2 Command Center and Log Terminal">
      <div className="panel-header">
        <div className="panel-title-group">
          <Terminal size={16} className="accent-amber" aria-hidden="true" />
          <h2 className="panel-title">Live C2 Command Center &amp; Log Terminal</h2>
          <span className={`badge ${c2Paused ? 'badge-warning' : 'badge-success'}`}>
            {c2Paused ? 'C2 PAUSED' : 'C2 ACTIVE'}
          </span>
        </div>

        <div className="c2-global-actions" role="toolbar" aria-label="Global C2 controls">
          {!canControlC2 && (
            <span className="badge badge-neutral">
              <Lock size={11} aria-hidden="true" /> Operator+ Required
            </span>
          )}
          <button
            type="button"
            className="btn btn-secondary btn-sm"
            disabled={!canControlC2 || !rangeId || busyCmd !== null}
            onClick={() => runGlobal('pause')}
          >
            <Pause size={14} /> Pause All
          </button>
          <button
            type="button"
            className="btn btn-secondary btn-sm"
            disabled={!canControlC2 || !rangeId || busyCmd !== null}
            onClick={() => runGlobal('resume')}
          >
            <Play size={14} /> Resume All
          </button>
          <button
            type="button"
            className="btn btn-danger btn-sm"
            disabled={!canControlC2 || !rangeId || busyCmd !== null}
            onClick={() => setConfirmKillOpen(true)}
          >
            <AlertOctagon size={14} /> Global Kill Switch
          </button>
        </div>
      </div>

      {controlFeedback && (
        <div className="c2-feedback-bar mono" role="status">
          <span>{controlFeedback}</span>
          <button
            type="button"
            className="icon-btn"
            onClick={() => setControlFeedback(null)}
            aria-label="Dismiss control feedback"
          >
            <X size={13} />
          </button>
        </div>
      )}

      <div className="c2-grid">
        {/* Task Queue & Execution List */}
        <div className="task-queue-pane">
          <div className="subpanel-header">
            <h3 className="subpanel-title">Task Queue &amp; Execution</h3>
            <span className="mono muted-text">{taskList.length} tasks</span>
          </div>

          {taskList.length === 0 ? (
            <div className="empty-state compact">
              <p className="empty-title">Task Queue Idle</p>
              <p className="empty-body">
                Queued and active scenario steps dispatched to <code>meteor-bot</code> agents appear
                here.
              </p>
            </div>
          ) : (
            <ul className="task-list" data-testid="c2-task-list">
              {taskList.map((task) => {
                const isActionable =
                  task.status === 'queued' || task.status === 'running' || task.status === 'paused';
                return (
                  <li key={task.task_id} className="task-card">
                    <div className="task-card-top">
                      <span className="mono bold">{task.task_id}</span>
                      <span className={`badge badge-task-${task.status}`}>
                        {task.status.toUpperCase()}
                      </span>
                    </div>
                    <div className="task-card-meta mono">
                      <span>{task.mitre_technique_id || 'ART'}</span>
                      <span>Agent: {task.agent_id || '-'}</span>
                      {task.target_host && <span>Target: {task.target_host}</span>}
                    </div>
                    {isActionable && (
                      <div className="task-card-actions">
                        <button
                          type="button"
                          className="btn btn-xs btn-secondary"
                          disabled={!canControlC2 || busyCmd !== null}
                          onClick={() => runTask(task, 'prioritize')}
                        >
                          <ArrowUpCircle size={12} /> Prioritize
                        </button>
                        <button
                          type="button"
                          className="btn btn-xs btn-danger"
                          disabled={!canControlC2 || busyCmd !== null}
                          onClick={() => runTask(task, 'abort')}
                        >
                          <Square size={12} /> Abort
                        </button>
                      </div>
                    )}
                  </li>
                );
              })}
            </ul>
          )}
        </div>

        {/* Real-time ANSI-Clean Log Terminal */}
        <div className="log-terminal-pane">
          <div className="terminal-toolbar">
            <div className="search-input-wrap">
              <Search size={14} className="search-icon" aria-hidden="true" />
              <input
                type="search"
                className="text-input search-input mono"
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                placeholder="Search stdout / stderr / task ID..."
                aria-label="Search execution logs"
              />
            </div>

            <div className="terminal-filters">
              <select
                className="select-input mono"
                value={streamFilter}
                onChange={(e) =>
                  setStreamFilter(e.target.value as 'all' | 'stdout' | 'stderr' | 'system')
                }
                aria-label="Filter logs by stream"
              >
                <option value="all">Stream: All</option>
                <option value="stdout">stdout</option>
                <option value="stderr">stderr</option>
                <option value="system">system</option>
              </select>

              <select
                className="select-input mono"
                value={agentFilter}
                onChange={(e) => setAgentFilter(e.target.value)}
                aria-label="Filter logs by agent"
              >
                <option value="all">Agent: All</option>
                {distinctAgents.map((ag) => (
                  <option key={ag} value={ag}>
                    {ag}
                  </option>
                ))}
              </select>

              <label className="checkbox-inline mono">
                <input
                  type="checkbox"
                  checked={autoScroll}
                  onChange={(e) => setAutoScroll(e.target.checked)}
                />
                <span>Follow</span>
              </label>
            </div>
          </div>

          <div
            className="terminal-stream mono"
            ref={logScrollRef}
            role="log"
            aria-live="polite"
            data-testid="c2-log-terminal"
          >
            {filteredLogs.length === 0 ? (
              <div className="terminal-empty">
                {logs.length === 0
                  ? 'Waiting for execution log stream...'
                  : 'No log lines match the active filter.'}
              </div>
            ) : (
              filteredLogs.map((entry) => (
                <div key={entry.id} className={`log-line log-${entry.stream}`}>
                  <span className="log-ts">{formatTimestamp(entry.timestamp)}</span>
                  <span className="log-agent">{entry.agent_id}</span>
                  <span className="log-task">[{entry.task_id}:{entry.stream}]</span>
                  <span className="log-text">{stripAnsi(entry.chunk)}</span>
                </div>
              ))
            )}
          </div>
        </div>
      </div>

      {/* Double-Confirm Global Kill Switch Dialog */}
      {confirmKillOpen && (
        <div className="modal-backdrop" role="presentation" onClick={() => setConfirmKillOpen(false)}>
          <div
            className="modal-card"
            role="dialog"
            aria-modal="true"
            aria-labelledby="kill-switch-title"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="modal-header">
              <AlertOctagon size={20} className="accent-crimson" aria-hidden="true" />
              <h3 id="kill-switch-title">Trigger Global C2 Kill Switch?</h3>
            </div>
            <p className="modal-body">
              This immediately dispatches <code>kill_switch</code> to every connected{' '}
              <code>meteor-bot</code> agent in range <code>{rangeId}</code>, aborting all running
              and queued attack tasks.
            </p>
            <div className="modal-actions">
              <button
                type="button"
                className="btn btn-secondary"
                onClick={() => setConfirmKillOpen(false)}
              >
                Cancel
              </button>
              <button
                type="button"
                className="btn btn-danger"
                disabled={busyCmd !== null}
                onClick={() => runGlobal('kill_switch')}
              >
                {busyCmd === 'kill_switch' ? 'Triggering...' : 'Confirm Kill Switch'}
              </button>
            </div>
          </div>
        </div>
      )}
    </section>
  );
}
