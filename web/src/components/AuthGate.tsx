// SPDX-License-Identifier: MPL-2.0

import { useState, type FormEvent } from 'react';
import { Eye, EyeOff, KeyRound, Lock, ShieldAlert, ShieldCheck } from 'lucide-react';
import type { StorageMode } from '../types/meteor';

export interface AuthGateProps {
  storageMode: StorageMode;
  submitting: boolean;
  error: string | null;
  onLogin: (token: string) => Promise<void>;
}

export function AuthGate({ storageMode, submitting, error, onLogin }: AuthGateProps) {
  const [token, setToken] = useState('');
  const [showToken, setShowToken] = useState(false);
  const [localError, setLocalError] = useState<string | null>(null);

  async function handleSubmit(ev: FormEvent) {
    ev.preventDefault();
    const cleaned = token.trim();
    if (!cleaned) {
      setLocalError('Enter a METEOR API bearer token to authenticate.');
      return;
    }
    setLocalError(null);
    await onLogin(cleaned);
  }

  const displayError = localError ?? error;

  return (
    <div className="auth-gate" role="main" aria-labelledby="auth-gate-title">
      <div className="auth-card">
        <div className="auth-header">
          <div className="auth-emblem" aria-hidden="true">
            <ShieldCheck size={24} />
          </div>
          <div>
            <div className="auth-brand-row">
              <span className="brand-wordmark">METEOR</span>
              <span className="badge badge-info">{storageMode.toUpperCase()}</span>
            </div>
            <h1 id="auth-gate-title" className="auth-title">
              Command Center Authentication
            </h1>
          </div>
        </div>

        <p className="auth-description">
          Multi-user RBAC server mode is active. Authenticate with an issued Bearer API token
          to inspect cyber ranges, SIEM telemetry, and live C2 channels.
        </p>

        <form onSubmit={handleSubmit} className="auth-form" noValidate>
          <label htmlFor="meteor-token-input" className="field-label">
            <KeyRound size={14} aria-hidden="true" />
            <span>API Bearer Token</span>
          </label>
          <div className="token-input-wrap">
            <input
              id="meteor-token-input"
              name="token"
              type={showToken ? 'text' : 'password'}
              value={token}
              onChange={(e) => setToken(e.target.value)}
              placeholder="mtr_..."
              autoComplete="off"
              spellCheck={false}
              disabled={submitting}
              className="text-input mono"
              aria-invalid={displayError ? 'true' : 'false'}
              aria-describedby={displayError ? 'auth-error-msg' : 'auth-hint-msg'}
            />
            <button
              type="button"
              className="icon-btn"
              onClick={() => setShowToken((prev) => !prev)}
              aria-label={showToken ? 'Hide token' : 'Show token'}
              title={showToken ? 'Hide token' : 'Show token'}
            >
              {showToken ? <EyeOff size={16} /> : <Eye size={16} />}
            </button>
          </div>

          {displayError && (
            <div id="auth-error-msg" className="alert-banner alert-danger" role="alert">
              <ShieldAlert size={16} aria-hidden="true" />
              <span>{displayError}</span>
            </div>
          )}

          <button
            type="submit"
            className="btn btn-primary btn-block"
            disabled={submitting}
          >
            <Lock size={15} aria-hidden="true" />
            <span>{submitting ? 'Verifying Token...' : 'Authenticate Session'}</span>
          </button>

          <p id="auth-hint-msg" className="auth-hint">
            Token is verified against <code>GET /api/v1/auth/me</code> and kept in session storage
            for this browser tab only. Role permissions (<code>admin</code>, <code>operator</code>,{' '}
            <code>viewer</code>) are enforced server-side.
          </p>
        </form>
      </div>
    </div>
  );
}
