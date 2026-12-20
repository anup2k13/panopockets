import React from 'react';
import type { AuthBindingStatus, AuthStatusKind, SessionState } from '../lib/types';
import {
  CheckIcon,
  LockIcon,
  RefreshIcon,
  ShieldIcon,
  WarningIcon,
} from '../a2ui/icons';

interface SignInGateProps {
  session: SessionState;
  connectionError: string | null;
  busy: boolean;
  onSignIn: (domain?: string) => void | Promise<void>;
  onRetryConnection: () => void | Promise<void>;
  allowSandboxPreview?: boolean;
  onEnterSandboxPreview?: () => void;
}

const STATUS_DISPLAY: Record<AuthStatusKind, { label: string; tone: string }> = {
  verified: { label: 'Verified', tone: 'positive' },
  pending: { label: 'Sign-In Required', tone: 'notice' },
  reauth_required: { label: 'Re-auth Required', tone: 'notice' },
  expired: { label: 'Expired', tone: 'negative' },
  error: { label: 'Unavailable', tone: 'negative' },
  unavailable: { label: 'Not Connected', tone: 'neutral' },
};

const BINDING_ORDER: ReadonlyArray<keyof SessionState['authBindings']> = [
  'automation_auth',
  'github_copilot',
  'workiq_entra',
  'main_deepagent',
];

export const SignInGate: React.FC<SignInGateProps> = ({
  session,
  connectionError,
  busy,
  onSignIn,
  onRetryConnection,
  allowSandboxPreview = false,
  onEnterSandboxPreview,
}) => {
  const bindings: AuthBindingStatus[] = BINDING_ORDER.map(
    (key) => session.authBindings[key],
  );
  const allVerified = bindings.every((b) => b.status === 'verified');

  return (
    <main id="main-content" className="pp-signin-shell">
      <section className="pp-signin-card" aria-labelledby="signin-heading">
        <header className="pp-signin-card__header">
          <div className="pp-brand-mark" aria-hidden="true">
            <ShieldIcon size={22} />
          </div>
          <div>
            <h1 id="signin-heading" className="pp-signin-card__title">
              PanoPockets
            </h1>
            <p className="wf-meta-caption">
              Enterprise-governed personal assistant · Locked client configuration
            </p>
          </div>
        </header>

        {session.bundleVersion !== null && (
          <p className="pp-signin-bundle-meta">
            <LockIcon size={13} />
            <span>
              Signed Control Plane Bundle v{session.bundleVersion}
              {session.offlineReadOnly ? ' · Offline Read-Only Mode' : ' · Policy Enforced'}
            </span>
          </p>
        )}

        {connectionError && (
          <div className="wf-alert-inline wf-alert-inline--danger" role="alert">
            <WarningIcon size={15} />
            <span>{connectionError}</span>
          </div>
        )}

        <section aria-labelledby="bindings-heading">
          <h2 id="bindings-heading" className="wf-subheading">
            Bound Identity Status (4 Domains)
          </h2>
          <ul className="pp-binding-list">
            {bindings.map((binding) => {
              const display = STATUS_DISPLAY[binding.status];
              return (
                <li key={binding.domain} className="pp-binding-item">
                  <div className="pp-binding-item__info">
                    <div className="pp-binding-item__title-row">
                      <strong>{binding.displayName}</strong>
                      <span className={`wf-pill wf-pill--${display.tone}`}>
                        {binding.status === 'verified' ? (
                          <CheckIcon size={12} />
                        ) : (
                          <WarningIcon size={12} />
                        )}
                        {display.label}
                      </span>
                    </div>
                    <p className="wf-meta-caption">
                      {binding.principalLabel ? (
                        <span className="wf-mono">{binding.principalLabel} · </span>
                      ) : null}
                      {binding.detail}
                    </p>
                  </div>

                  {binding.actionRequired && (
                    <button
                      type="button"
                      className="wf-btn wf-btn--secondary wf-btn--sm"
                      disabled={busy}
                      onClick={() => void onSignIn(binding.domain)}
                    >
                      {binding.status === 'reauth_required' ? 'Re-authenticate' : 'Connect'}
                    </button>
                  )}
                </li>
              );
            })}
          </ul>
        </section>

        <footer className="pp-signin-card__footer">
          <button
            type="button"
            className="wf-btn wf-btn--primary"
            disabled={busy}
            onClick={() => void onSignIn()}
          >
            {allVerified ? 'Open Workspace' : 'Sign In with Corporate Identity'}
          </button>
          <button
            type="button"
            className="wf-btn wf-btn--secondary"
            disabled={busy}
            onClick={() => void onRetryConnection()}
          >
            <RefreshIcon size={14} />
            Check Status
          </button>
          {allowSandboxPreview && onEnterSandboxPreview && (
            <button
              type="button"
              className="wf-btn wf-btn--ghost"
              onClick={onEnterSandboxPreview}
            >
              Load Synthetic Preview
            </button>
          )}
        </footer>

        <p className="pp-signin-policy-note">
          Skills, prompts, connector endpoints, and policies are centrally managed and signed by IT.
          No local configuration changes are permitted.
        </p>
      </section>
    </main>
  );
};
