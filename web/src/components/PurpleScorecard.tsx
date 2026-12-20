// SPDX-License-Identifier: MPL-2.0

import { useEffect, useMemo, useState, type FormEvent } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  Clock,
  Crosshair,
  Lock,
  Radio,
  ShieldCheck,
  Target,
} from 'lucide-react';
import type {
  AlertEventItem,
  ContainRequest,
  MTTDRecord,
  PurpleScorecardSummary,
  TriageRequest,
} from '../types/meteor';
import {
  formatDurationSec,
  formatPercent,
  formatSIEMProvider,
  formatTimestamp,
  shortHash,
} from '../utils/format';

export interface PurpleScorecardProps {
  rangeId?: string | null;
  scorecard: PurpleScorecardSummary;
  records: MTTDRecord[];
  alerts: AlertEventItem[];
  defaultProvider?: string;
  currentUsername: string;
  canRespond: boolean;
  onSubmitTriage: (req: TriageRequest) => Promise<void>;
  onSubmitContain: (req: ContainRequest) => Promise<void>;
}

type ActiveFormState =
  | { taskId: string; mode: 'triage' }
  | { taskId: string; mode: 'contain' }
  | null;

export function PurpleScorecard({
  rangeId,
  scorecard,
  records,
  alerts,
  defaultProvider,
  currentUsername,
  canRespond,
  onSubmitTriage,
  onSubmitContain,
}: PurpleScorecardProps) {
  const [activeForm, setActiveForm] = useState<ActiveFormState>(null);
  const [analyst, setAnalyst] = useState(currentUsername || 'analyst');
  const [notesOrAction, setNotesOrAction] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [formError, setFormError] = useState<string | null>(null);
  const [providerFilter, setProviderFilter] = useState<'ALL' | 'Wazuh' | 'ELK' | 'Custom'>('ALL');

  // Prevent stale inline response forms from leaking across range switches.
  useEffect(() => {
    setActiveForm(null);
    setNotesOrAction('');
    setFormError(null);
  }, [rangeId]);

  const filteredAlerts = useMemo(() => {
    if (providerFilter === 'ALL') return alerts;
    return alerts.filter((a) => formatSIEMProvider(a.provider) === providerFilter);
  }, [alerts, providerFilter]);

  function openForm(taskId: string, mode: 'triage' | 'contain') {
    setFormError(null);
    setAnalyst(currentUsername || 'soc-analyst');
    setNotesOrAction('');
    setActiveForm({ taskId, mode });
  }

  async function handleFormSubmit(ev: FormEvent) {
    ev.preventDefault();
    if (!activeForm || !canRespond) return;
    const cleanAnalyst = analyst.trim();
    const cleanText = notesOrAction.trim();
    if (!cleanAnalyst) {
      setFormError('Analyst name is required.');
      return;
    }
    if (activeForm.mode === 'contain' && !cleanText) {
      setFormError('Specify a containment action (e.g., isolate-host, kill-process).');
      return;
    }

    setSubmitting(true);
    setFormError(null);
    try {
      if (activeForm.mode === 'triage') {
        await onSubmitTriage({
          task_id: activeForm.taskId,
          analyst: cleanAnalyst,
          notes: cleanText,
        });
      } else {
        await onSubmitContain({
          task_id: activeForm.taskId,
          analyst: cleanAnalyst,
          action: cleanText,
        });
      }
      setActiveForm(null);
      setNotesOrAction('');
    } catch (err) {
      setFormError(err instanceof Error ? err.message : 'Failed to record response action');
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <section className="panel purple-panel" aria-label="Purple Team Scorecard and SIEM Telemetry">
      <div className="panel-header">
        <div className="panel-title-group">
          <Target size={16} className="accent-emerald" aria-hidden="true" />
          <h2 className="panel-title">Purple Team Scorecard &amp; SIEM Telemetry</h2>
          <span className="panel-subtitle mono">
            {scorecard.detected_steps}/{scorecard.total_steps} detected
          </span>
        </div>
        {!canRespond && (
          <span className="badge badge-neutral" title="Viewer role is read-only">
            <Lock size={11} aria-hidden="true" /> Read-Only Viewer
          </span>
        )}
      </div>

      {/* KPI Strip */}
      <div className="kpi-strip" role="list" aria-label="Purple team metrics">
        <div className="kpi-card" role="listitem">
          <span className="kpi-label">Detection Rate</span>
          <strong className="kpi-value accent-cyan tabular-nums">
            {formatPercent(scorecard.detection_rate_pct)}
          </strong>
          <span className="kpi-sub mono">
            {scorecard.detected_steps} / {scorecard.total_steps} steps
          </span>
        </div>

        <div className="kpi-card" role="listitem">
          <span className="kpi-label">Triage Rate</span>
          <strong className="kpi-value accent-amber tabular-nums">
            {formatPercent(scorecard.triage_rate_pct)}
          </strong>
          <span className="kpi-sub mono">
            {scorecard.triaged_steps} / {scorecard.total_steps} triaged
          </span>
        </div>

        <div className="kpi-card" role="listitem">
          <span className="kpi-label">Containment Rate</span>
          <strong className="kpi-value accent-emerald tabular-nums">
            {formatPercent(scorecard.containment_rate_pct)}
          </strong>
          <span className="kpi-sub mono">
            {scorecard.contained_steps} / {scorecard.total_steps} contained
          </span>
        </div>

        <div className="kpi-card" role="listitem">
          <span className="kpi-label">
            <Clock size={12} aria-hidden="true" /> Mean MTTD
          </span>
          <strong className="kpi-value tabular-nums">
            {scorecard.detected_steps > 0 ? formatDurationSec(scorecard.mean_mttd_sec) : '-'}
          </strong>
          <span className="kpi-sub mono">Attack to Alert</span>
        </div>

        <div className="kpi-card" role="listitem">
          <span className="kpi-label">
            <Crosshair size={12} aria-hidden="true" /> Mean MTTT
          </span>
          <strong className="kpi-value tabular-nums">
            {scorecard.triaged_steps > 0 ? formatDurationSec(scorecard.mean_mttt_sec) : '-'}
          </strong>
          <span className="kpi-sub mono">Alert to Triage</span>
        </div>

        <div className="kpi-card" role="listitem">
          <span className="kpi-label">
            <ShieldCheck size={12} aria-hidden="true" /> Mean MTTC
          </span>
          <strong className="kpi-value tabular-nums">
            {scorecard.contained_steps > 0 ? formatDurationSec(scorecard.mean_mttc_sec) : '-'}
          </strong>
          <span className="kpi-sub mono">Alert to Contain</span>
        </div>
      </div>

      {/* Main Split: Correlation Table + Live SIEM Alert Feed */}
      <div className="purple-grid">
        <div className="correlation-wrap">
          <div className="subpanel-header">
            <h3 className="subpanel-title">Multi-Key Attack Correlation</h3>
            <span className="mono muted-text">{records.length} steps</span>
          </div>

          {records.length === 0 ? (
            <div className="empty-state compact">
              <CheckCircle2 size={22} className="muted-icon" aria-hidden="true" />
              <p className="empty-title">No Scenario Executions Recorded</p>
              <p className="empty-body">
                Run an Atomic Red Team scenario with <code>meteor load</code> to correlate MITRE
                techniques against live SIEM alerts.
              </p>
            </div>
          ) : (
            <div className="table-scroll">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>MITRE</th>
                    <th>Target</th>
                    <th>Cmd Hash</th>
                    <th>SIEM</th>
                    <th className="num-col">MTTD</th>
                    <th className="num-col">MTTT</th>
                    <th className="num-col">MTTC</th>
                    <th>Response</th>
                  </tr>
                </thead>
                <tbody>
                  {records.map((rec) => {
                    const providerLabel = formatSIEMProvider(rec.siem_provider ?? defaultProvider);
                    const isEditingThis = activeForm?.taskId === rec.task_id;
                    const statusClass = rec.contained_at
                      ? 'contained'
                      : rec.triaged_at
                        ? 'triaged'
                        : rec.alerted_at
                          ? 'detected'
                          : 'undetected';

                    return (
                      <tr key={rec.task_id} className={isEditingThis ? 'row-active' : undefined}>
                        <td>
                          <div className="mitre-cell">
                            <span className={`status-dot dot-${statusClass}`} />
                            <span className="mono bold">{rec.mitre_technique_id || '-'}</span>
                          </div>
                          <span className="cell-sub mono">{rec.task_id}</span>
                        </td>
                        <td className="mono">{rec.target_host || '-'}</td>
                        <td className="mono" title={rec.command_hash || 'No hash'}>
                          {shortHash(rec.command_hash)}
                        </td>
                        <td>
                          <span className={`badge badge-siem-${providerLabel.toLowerCase()}`}>
                            {providerLabel}
                          </span>
                        </td>
                        <td className="num-col mono tabular-nums">
                          {rec.alerted_at ? formatDurationSec(rec.mttd_sec) : 'Pending'}
                        </td>
                        <td className="num-col mono tabular-nums">
                          {rec.triaged_at ? formatDurationSec(rec.mttt_sec) : '-'}
                        </td>
                        <td className="num-col mono tabular-nums">
                          {rec.contained_at ? formatDurationSec(rec.mttc_sec) : '-'}
                        </td>
                        <td>
                          <div className="row-actions">
                            {rec.triaged_at ? (
                              <span
                                className="badge badge-warning"
                                title={
                                  rec.triage_notes
                                    ? `${rec.triage_analyst ?? 'analyst'}: ${rec.triage_notes}`
                                    : undefined
                                }
                              >
                                Triaged
                              </span>
                            ) : (
                              <button
                                type="button"
                                className="btn btn-xs btn-secondary"
                                disabled={!canRespond}
                                onClick={() => openForm(rec.task_id, 'triage')}
                                aria-label={`Triage task ${rec.task_id}`}
                              >
                                Triage
                              </button>
                            )}

                            {rec.contained_at ? (
                              <span
                                className="badge badge-success"
                                title={
                                  rec.containment_action
                                    ? `${rec.containment_analyst ?? 'analyst'}: ${rec.containment_action}`
                                    : undefined
                                }
                              >
                                Contained
                              </span>
                            ) : (
                              <button
                                type="button"
                                className="btn btn-xs btn-emerald"
                                disabled={!canRespond}
                                onClick={() => openForm(rec.task_id, 'contain')}
                                aria-label={`Contain task ${rec.task_id}`}
                              >
                                Contain
                              </button>
                            )}
                          </div>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}

          {/* Inline Triage / Contain Action Form */}
          {activeForm && canRespond && (
            <form
              className="inline-response-form"
              onSubmit={handleFormSubmit}
              data-testid="purple-response-form"
            >
              <div className="inline-form-header">
                <strong className="mono">
                  {activeForm.mode === 'triage' ? 'Record Triage (MTTT)' : 'Record Containment (MTTC)'}{' '}
                  for {activeForm.taskId}
                </strong>
                <button
                  type="button"
                  className="btn btn-xs btn-ghost"
                  onClick={() => setActiveForm(null)}
                >
                  Cancel
                </button>
              </div>
              <div className="inline-form-fields">
                <label className="compact-field">
                  <span>Analyst</span>
                  <input
                    type="text"
                    className="text-input mono"
                    value={analyst}
                    onChange={(e) => setAnalyst(e.target.value)}
                    placeholder="soc-analyst"
                    required
                  />
                </label>
                <label className="compact-field grow">
                  <span>{activeForm.mode === 'triage' ? 'Triage Notes' : 'Containment Action'}</span>
                  <input
                    type="text"
                    className="text-input"
                    value={notesOrAction}
                    onChange={(e) => setNotesOrAction(e.target.value)}
                    placeholder={
                      activeForm.mode === 'triage'
                        ? 'Validated Sysmon EventID 1 + Wazuh rule match'
                        : 'host-isolated / kill-process / revoke-kerberos-tgt'
                    }
                    required={activeForm.mode === 'contain'}
                  />
                </label>
                <button type="submit" className="btn btn-primary btn-sm" disabled={submitting}>
                  {submitting
                    ? 'Saving...'
                    : activeForm.mode === 'triage'
                      ? 'Submit Triage'
                      : 'Submit Contain'}
                </button>
              </div>
              {formError && (
                <div className="alert-banner alert-danger" role="alert">
                  <AlertTriangle size={14} aria-hidden="true" />
                  <span>{formError}</span>
                </div>
              )}
            </form>
          )}
        </div>

        {/* Live Streaming SIEM Alert Feed */}
        <div className="alert-feed-wrap">
          <div className="subpanel-header">
            <div className="subpanel-title-row">
              <Radio size={14} className="accent-cyan" aria-hidden="true" />
              <h3 className="subpanel-title">Live SIEM Alert Feed</h3>
            </div>
            <div className="filter-pills" role="group" aria-label="Filter alerts by SIEM provider">
              {(['ALL', 'Wazuh', 'ELK', 'Custom'] as const).map((prov) => (
                <button
                  key={prov}
                  type="button"
                  className={`pill-btn ${providerFilter === prov ? 'is-active' : ''}`}
                  onClick={() => setProviderFilter(prov)}
                >
                  {prov}
                </button>
              ))}
            </div>
          </div>

          {filteredAlerts.length === 0 ? (
            <div className="empty-state compact">
              <Radio size={20} className="muted-icon" aria-hidden="true" />
              <p className="empty-title">Listening for SIEM Webhooks</p>
              <p className="empty-body">
                Normalized alerts streamed over <code>/ws/events</code> appear here in real time.
              </p>
            </div>
          ) : (
            <ul className="alert-feed-list" aria-live="polite" data-testid="siem-alert-feed">
              {filteredAlerts.map((alert) => {
                const provLabel = formatSIEMProvider(alert.provider);
                return (
                  <li key={alert.alert_id} className="alert-feed-item">
                    <div className="alert-item-top">
                      <span className={`badge badge-siem-${provLabel.toLowerCase()}`}>
                        {provLabel}
                      </span>
                      <span className="mono alert-rule">Rule {alert.rule_id}</span>
                      <span className="mono alert-ts">{formatTimestamp(alert.timestamp)}</span>
                    </div>
                    <p className="alert-desc">{alert.description}</p>
                    <div className="alert-meta mono">
                      <span>Host: {alert.agent_name ? `${alert.agent_name} (${alert.source_ip})` : alert.source_ip}</span>
                      {alert.mitre_ids.length > 0 && (
                        <span className="mitre-tags">
                          {alert.mitre_ids.map((id) => (
                            <span key={id} className="mitre-chip">
                              {id}
                            </span>
                          ))}
                        </span>
                      )}
                    </div>
                  </li>
                );
              })}
            </ul>
          )}
        </div>
      </div>
    </section>
  );
}
