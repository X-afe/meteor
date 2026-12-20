// SPDX-License-Identifier: MPL-2.0

import { useCallback, useEffect, useMemo, useReducer, useRef, useState } from 'react';
import {
  AlertTriangle,
  Database,
  Globe,
  LayoutDashboard,
  LogOut,
  RefreshCw,
  Shield,
  Target,
  Terminal,
  UserCheck,
  Wifi,
  WifiOff,
} from 'lucide-react';
import { ApiError, MeteorApiClient, resolveApiBase } from './api/client';
import { MeteorWebSocketClient } from './api/ws';
import { AuthGate } from './components/AuthGate';
import { C2Console, RangeSidebar } from './components/C2Console';
import { PurpleScorecard } from './components/PurpleScorecard';
import { TopologyVisualizer } from './components/TopologyVisualizer';
import { createInitialRangeState, rangeStateReducer } from './state/rangeReducer';
import type {
  AuthUser,
  C2ControlAction,
  ConnectionStatus,
  ContainRequest,
  HealthResponse,
  RangeSummary,
  TriageRequest,
} from './types/meteor';
import { canOperate, roleBadgeLabel, rolePermissionHint } from './utils/rbac';

type ViewTab = 'overview' | 'topology' | 'scorecard' | 'c2';

const SESSION_TOKEN_KEY = 'meteor.dashboard.bearer_token';

function readStoredToken(): string | null {
  try {
    return window.sessionStorage.getItem(SESSION_TOKEN_KEY);
  } catch {
    return null;
  }
}

function writeStoredToken(token: string | null): void {
  try {
    if (token) {
      window.sessionStorage.setItem(SESSION_TOKEN_KEY, token);
    } else {
      window.sessionStorage.removeItem(SESSION_TOKEN_KEY);
    }
  } catch {
    // Ignore storage restriction errors in sandboxed contexts.
  }
}

export function App() {
  const apiBase = useMemo(() => resolveApiBase(), []);
  const clientRef = useRef<MeteorApiClient | null>(null);
  if (!clientRef.current) {
    clientRef.current = new MeteorApiClient({ baseUrl: apiBase, token: readStoredToken() });
  }
  const client = clientRef.current;

  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [healthLoading, setHealthLoading] = useState(true);
  const [healthError, setHealthError] = useState<string | null>(null);

  const [authUser, setAuthUser] = useState<AuthUser | null>(null);
  const [authToken, setAuthToken] = useState<string | null>(() => readStoredToken());
  const [authSubmitting, setAuthSubmitting] = useState(false);
  const [authError, setAuthError] = useState<string | null>(null);

  const [ranges, setRanges] = useState<RangeSummary[]>([]);
  const [rangesLoading, setRangesLoading] = useState(false);
  const [selectedRangeId, setSelectedRangeId] = useState<string | null>(null);
  const [detailLoading, setDetailLoading] = useState(false);
  const [apiBannerError, setApiBannerError] = useState<string | null>(null);

  const [wsStatus, setWsStatus] = useState<ConnectionStatus>('OFFLINE');
  const wsRef = useRef<MeteorWebSocketClient | null>(null);
  const detailReqSeqRef = useRef(0);
  const detailAbortRef = useRef<AbortController | null>(null);

  const [activeTab, setActiveTab] = useState<ViewTab>('overview');
  const [rangeState, dispatch] = useReducer(rangeStateReducer, undefined, createInitialRangeState);

  const authRequired = health?.auth_required ?? false;
  const isAuthenticated = !authRequired || authUser !== null;
  const operatorAllowed = canOperate(authUser?.role, authRequired);

  const handleSessionExpiry = useCallback((err: unknown) => {
    if (err instanceof ApiError && err.status === 401) {
      client.setToken(null);
      writeStoredToken(null);
      setAuthToken(null);
      setAuthUser(null);
      setAuthError('Session expired or token revoked. Authenticate again.');
      return true;
    }
    return false;
  }, [client]);

  const loadHealthAndAuth = useCallback(async () => {
    setHealthLoading(true);
    setHealthError(null);
    try {
      const h = await client.getHealth();
      setHealth(h);

      if (h.auth_required) {
        const stored = readStoredToken();
        if (stored) {
          client.setToken(stored);
          try {
            const me = await client.getMe();
            setAuthToken(stored);
            setAuthUser(me);
            setAuthError(null);
          } catch {
            client.setToken(null);
            writeStoredToken(null);
            setAuthToken(null);
            setAuthUser(null);
          }
        }
      } else {
        client.setToken(null);
        setAuthToken(null);
        setAuthUser(null);
        setAuthError(null);
      }
    } catch (err) {
      setHealth(null);
      setHealthError(
        err instanceof Error
          ? err.message
          : 'Unable to reach METEOR API server at /api/v1/health'
      );
    } finally {
      setHealthLoading(false);
    }
  }, [client]);

  useEffect(() => {
    void loadHealthAndAuth();
  }, [loadHealthAndAuth]);

  const handleLogin = useCallback(
    async (token: string) => {
      setAuthSubmitting(true);
      setAuthError(null);
      client.setToken(token);
      try {
        const me = await client.getMe();
        writeStoredToken(token);
        setAuthToken(token);
        setAuthUser(me);
      } catch (err) {
        client.setToken(null);
        writeStoredToken(null);
        setAuthToken(null);
        setAuthUser(null);
        if (err instanceof ApiError && err.status === 401) {
          setAuthError('Invalid or revoked API bearer token.');
        } else {
          setAuthError(err instanceof Error ? err.message : 'Authentication failed.');
        }
      } finally {
        setAuthSubmitting(false);
      }
    },
    [client]
  );

  const handleLogout = useCallback(() => {
    wsRef.current?.disconnect();
    client.setToken(null);
    writeStoredToken(null);
    setAuthToken(null);
    setAuthUser(null);
    setRanges([]);
    setSelectedRangeId(null);
    dispatch({ type: 'RESET' });
  }, [client]);

  const fetchRanges = useCallback(async () => {
    if (!health || !isAuthenticated) return;
    setRangesLoading(true);
    setApiBannerError(null);
    try {
      const list = await client.listRanges();
      setRanges(list);
      setSelectedRangeId((prev) => {
        if (prev && list.some((r) => r.range_id === prev)) {
          return prev;
        }
        return list[0]?.range_id ?? null;
      });
    } catch (err) {
      if (!handleSessionExpiry(err)) {
        setApiBannerError(err instanceof Error ? err.message : 'Failed to list ranges.');
      }
    } finally {
      setRangesLoading(false);
    }
  }, [client, handleSessionExpiry, health, isAuthenticated]);

  useEffect(() => {
    if (health && isAuthenticated) {
      void fetchRanges();
    }
  }, [health, isAuthenticated, fetchRanges]);

  const fetchRangeDetail = useCallback(
    async (rangeId: string) => {
      detailAbortRef.current?.abort();
      const controller = new AbortController();
      detailAbortRef.current = controller;
      const reqSeq = ++detailReqSeqRef.current;

      setDetailLoading(true);
      setApiBannerError(null);
      try {
        const detail = await client.getRangeDetail(rangeId, controller.signal);
        if (controller.signal.aborted || reqSeq !== detailReqSeqRef.current) {
          return;
        }
        dispatch({ type: 'HYDRATE_DETAIL', detail });
      } catch (err) {
        if (controller.signal.aborted || reqSeq !== detailReqSeqRef.current) {
          return;
        }
        if (!handleSessionExpiry(err)) {
          setApiBannerError(err instanceof Error ? err.message : 'Failed to load range details.');
        }
      } finally {
        if (reqSeq === detailReqSeqRef.current) {
          setDetailLoading(false);
        }
      }
    },
    [client, handleSessionExpiry]
  );

  useEffect(() => {
    if (!health || !isAuthenticated) return;
    dispatch({ type: 'RESET' });
    if (!selectedRangeId) {
      detailAbortRef.current?.abort();
      wsRef.current?.disconnect();
      setWsStatus('OFFLINE');
      return;
    }

    void fetchRangeDetail(selectedRangeId);

    const wsClient = new MeteorWebSocketClient({
      rangeId: selectedRangeId,
      token: authRequired ? authToken : null,
      apiBase,
      onFrame: (frame) => {
        dispatch({ type: 'WS_FRAME', frame });
      },
      onStatusChange: (status) => {
        setWsStatus(status);
      },
    });
    wsRef.current = wsClient;
    wsClient.connect();

    return () => {
      detailAbortRef.current?.abort();
      wsClient.disconnect();
      if (wsRef.current === wsClient) {
        wsRef.current = null;
      }
    };
  }, [apiBase, authRequired, authToken, fetchRangeDetail, health, isAuthenticated, selectedRangeId]);

  const handleSubmitTriage = useCallback(
    async (req: TriageRequest) => {
      if (!selectedRangeId) return;
      try {
        const res = await client.submitTriage(selectedRangeId, req);
        dispatch({
          type: 'APPLY_RECORD_UPDATE',
          record: res.record,
          scorecard: res.scorecard,
        });
      } catch (err) {
        handleSessionExpiry(err);
        throw err;
      }
    },
    [client, handleSessionExpiry, selectedRangeId]
  );

  const handleSubmitContain = useCallback(
    async (req: ContainRequest) => {
      if (!selectedRangeId) return;
      try {
        const res = await client.submitContain(selectedRangeId, req);
        dispatch({
          type: 'APPLY_RECORD_UPDATE',
          record: res.record,
          scorecard: res.scorecard,
        });
      } catch (err) {
        handleSessionExpiry(err);
        throw err;
      }
    },
    [client, handleSessionExpiry, selectedRangeId]
  );

  const handleGlobalC2 = useCallback(
    async (action: C2ControlAction) => {
      if (!selectedRangeId) return;
      try {
        await client.sendC2Control(selectedRangeId, { action });
        if (action === 'pause' || action === 'kill_switch') {
          dispatch({ type: 'SET_C2_PAUSED', paused: true });
        } else if (action === 'resume') {
          dispatch({ type: 'SET_C2_PAUSED', paused: false });
        }
      } catch (err) {
        handleSessionExpiry(err);
        throw err;
      }
    },
    [client, handleSessionExpiry, selectedRangeId]
  );

  const handleAgentOrTaskC2 = useCallback(
    async (agentId: string, action: C2ControlAction, taskId?: string) => {
      if (!selectedRangeId) return;
      try {
        await client.sendC2Control(selectedRangeId, {
          agent_id: agentId,
          action,
          task_id: taskId,
        });
      } catch (err) {
        handleSessionExpiry(err);
        throw err;
      }
    },
    [client, handleSessionExpiry, selectedRangeId]
  );

  // Initial health loading / disconnected state
  if (healthLoading) {
    return (
      <div className="boot-screen" role="status" aria-live="polite">
        <div className="boot-card">
          <Shield size={24} className="accent-cyan" aria-hidden="true" />
          <p className="boot-title">Connecting to METEOR Orchestrator...</p>
          <p className="mono muted-text">GET {apiBase}/health</p>
        </div>
      </div>
    );
  }

  if (!health) {
    return (
      <div className="boot-screen" role="main">
        <div className="boot-card boot-error">
          <WifiOff size={26} className="accent-crimson" aria-hidden="true" />
          <h1 className="boot-title">METEOR Backend Disconnected</h1>
          <p className="empty-body">
            {healthError ?? 'Could not reach the METEOR REST API server.'}
          </p>
          <p className="mono muted-text">
            Start server via <code>meteor serve --listen 127.0.0.1:8080</code>
          </p>
          <button
            type="button"
            className="btn btn-primary"
            onClick={() => void loadHealthAndAuth()}
          >
            <RefreshCw size={14} /> Retry Connection
          </button>
        </div>
      </div>
    );
  }

  // Multi-user RBAC gate when auth_required === true
  if (health.auth_required && !authUser) {
    return (
      <AuthGate
        storageMode={health.mode}
        submitting={authSubmitting}
        error={authError}
        onLogin={handleLogin}
      />
    );
  }

  return (
    <div className="app-shell">
      <header className="topbar">
        <div className="topbar-left">
          <div className="brand-lockup">
            <Shield size={18} className="accent-cyan" aria-hidden="true" />
            <span className="brand-wordmark">METEOR</span>
            <span className="brand-version mono">v0.2</span>
          </div>

          <nav className="view-tabs" aria-label="Dashboard views">
            <button
              type="button"
              className={`tab-btn ${activeTab === 'overview' ? 'is-active' : ''}`}
              onClick={() => setActiveTab('overview')}
            >
              <LayoutDashboard size={14} /> Overview
            </button>
            <button
              type="button"
              className={`tab-btn ${activeTab === 'topology' ? 'is-active' : ''}`}
              onClick={() => setActiveTab('topology')}
            >
              <Globe size={14} /> Topology
            </button>
            <button
              type="button"
              className={`tab-btn ${activeTab === 'scorecard' ? 'is-active' : ''}`}
              onClick={() => setActiveTab('scorecard')}
            >
              <Target size={14} /> Scorecard
            </button>
            <button
              type="button"
              className={`tab-btn ${activeTab === 'c2' ? 'is-active' : ''}`}
              onClick={() => setActiveTab('c2')}
            >
              <Terminal size={14} /> C2 Console
            </button>
          </nav>
        </div>

        <div className="topbar-right">
          <span className="badge badge-neutral mono" title={`StatePort backend: ${health.mode}`}>
            <Database size={12} aria-hidden="true" /> {health.mode.toUpperCase()}
          </span>

          <button
            type="button"
            className={`ws-pill ws-${wsStatus.toLowerCase()} mono`}
            onClick={() => wsRef.current?.reconnectNow()}
            title="WebSocket telemetry stream status (click to reconnect)"
            aria-label={`WebSocket status: ${wsStatus}`}
          >
            {wsStatus === 'CONNECTED' ? <Wifi size={13} /> : <WifiOff size={13} />}
            <span>{wsStatus}</span>
          </button>

          {authUser ? (
            <div className="user-pill" title={rolePermissionHint(authUser.role, true)}>
              <UserCheck size={14} className="accent-cyan" aria-hidden="true" />
              <span className="mono">{authUser.username}</span>
              <span className={`badge badge-role-${authUser.role} mono`}>
                {roleBadgeLabel(authUser.role)}
              </span>
              <button
                type="button"
                className="icon-btn"
                onClick={handleLogout}
                aria-label="Log out"
                title="Log out"
              >
                <LogOut size={14} />
              </button>
            </div>
          ) : (
            <span className="badge badge-info mono" title={rolePermissionHint(null, false)}>
              LOCAL MODE
            </span>
          )}
        </div>
      </header>

      {apiBannerError && (
        <div className="global-error-strip" role="alert">
          <AlertTriangle size={15} aria-hidden="true" />
          <span>{apiBannerError}</span>
          <button
            type="button"
            className="btn btn-xs btn-secondary"
            onClick={() => {
              void fetchRanges();
              if (selectedRangeId) void fetchRangeDetail(selectedRangeId);
            }}
          >
            Retry
          </button>
        </div>
      )}

      <div className="workspace-body">
        <RangeSidebar
          ranges={ranges}
          selectedRangeId={selectedRangeId}
          loading={rangesLoading}
          onSelectRange={setSelectedRangeId}
          onRefresh={() => void fetchRanges()}
        />

        <main className="main-stage" aria-busy={detailLoading}>
          {activeTab === 'overview' && (
            <div className="overview-stack">
              <TopologyVisualizer
                rangeId={selectedRangeId}
                topology={rangeState.topology}
                agents={rangeState.agents}
                records={rangeState.records}
                logs={rangeState.logs}
                tasks={rangeState.tasks}
                canControlC2={operatorAllowed}
                onAgentControl={handleAgentOrTaskC2}
              />
              <PurpleScorecard
                rangeId={selectedRangeId}
                scorecard={rangeState.scorecard}
                records={rangeState.records}
                alerts={rangeState.alerts}
                defaultProvider={rangeState.topology?.telemetry?.provider}
                currentUsername={authUser?.username ?? 'operator'}
                canRespond={operatorAllowed}
                onSubmitTriage={handleSubmitTriage}
                onSubmitContain={handleSubmitContain}
              />
              <C2Console
                rangeId={selectedRangeId}
                tasks={rangeState.tasks}
                logs={rangeState.logs}
                c2Paused={rangeState.c2Paused}
                canControlC2={operatorAllowed}
                onGlobalControl={handleGlobalC2}
                onTaskControl={handleAgentOrTaskC2}
              />
            </div>
          )}

          {activeTab === 'topology' && (
            <TopologyVisualizer
              rangeId={selectedRangeId}
              topology={rangeState.topology}
              agents={rangeState.agents}
              records={rangeState.records}
              logs={rangeState.logs}
              tasks={rangeState.tasks}
              canControlC2={operatorAllowed}
              onAgentControl={handleAgentOrTaskC2}
              expanded
            />
          )}

          {activeTab === 'scorecard' && (
            <PurpleScorecard
              rangeId={selectedRangeId}
              scorecard={rangeState.scorecard}
              records={rangeState.records}
              alerts={rangeState.alerts}
              defaultProvider={rangeState.topology?.telemetry?.provider}
              currentUsername={authUser?.username ?? 'operator'}
              canRespond={operatorAllowed}
              onSubmitTriage={handleSubmitTriage}
              onSubmitContain={handleSubmitContain}
            />
          )}

          {activeTab === 'c2' && (
            <C2Console
              rangeId={selectedRangeId}
              tasks={rangeState.tasks}
              logs={rangeState.logs}
              c2Paused={rangeState.c2Paused}
              canControlC2={operatorAllowed}
              onGlobalControl={handleGlobalC2}
              onTaskControl={handleAgentOrTaskC2}
            />
          )}
        </main>
      </div>
    </div>
  );
}
