import React, { useEffect, useId, useMemo, useState } from 'react';
import type { ActionApprovalCardProps } from './schemas';
import { CheckIcon, CloseIcon, ShieldIcon, WarningIcon } from './icons';

interface Props extends ActionApprovalCardProps {
  onDecision?: (decision: {
    intentId: string;
    nonce: string;
    paramsSha256: string;
    decision: 'approve' | 'reject';
  }) => void | Promise<void>;
}

function formatRemaining(expiresAtMs: number, nowMs: number): string {
  const diffSec = Math.max(0, Math.floor((expiresAtMs - nowMs) / 1000));
  if (diffSec === 0) return 'Expired';
  const mins = Math.floor(diffSec / 60);
  const secs = diffSec % 60;
  return `${mins}m ${String(secs).padStart(2, '0')}s`;
}

/**
 * Daemon-authored trusted HITL approval card (PLAN.md §3.5 & §9.2).
 * Displays immutable ActionIntent fields, canonical JSON params, hash, nonce,
 * and expiry countdown bound strictly to daemon verification.
 */
export const ActionApprovalCard: React.FC<Props> = ({
  intentId,
  nonce,
  principalId,
  actionType,
  targetLabel,
  targetRevision,
  canonicalParams,
  paramsSha256,
  expiresAt,
  daemonAuthored,
  status,
  isMockAction,
  onDecision,
}) => {
  const paramsCaptionId = useId();
  const expiresMs = useMemo(() => Date.parse(expiresAt) || 0, [expiresAt]);
  const [nowMs, setNowMs] = useState(() => Date.now());
  const [submitting, setSubmitting] = useState(false);

  useEffect(() => {
    if (status !== 'pending' || expiresMs <= 0) return;
    const timer = window.setInterval(() => setNowMs(Date.now()), 1000);
    return () => window.clearInterval(timer);
  }, [status, expiresMs]);

  const isExpired = status === 'expired' || (expiresMs > 0 && nowMs >= expiresMs);
  const canAct = status === 'pending' && !isExpired && !submitting && daemonAuthored;
  const serializedParams = useMemo(
    () => JSON.stringify(canonicalParams, null, 2),
    [canonicalParams],
  );

  const handleDecision = async (decision: 'approve' | 'reject') => {
    if (!canAct || !onDecision) return;
    setSubmitting(true);
    try {
      await onDecision({ intentId, nonce, paramsSha256, decision });
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <article
      className="wf-card wf-card--trusted wf-hitl-card"
      data-intent-id={intentId}
      data-daemon-authored={daemonAuthored ? 'true' : 'false'}
    >
      <div className="wf-trust-strip">
        <ShieldIcon size={14} />
        <span>
          <strong>Daemon-Authored Action Intent</strong>
          {isMockAction ? ' · Sandbox Mock Action' : ''}
        </span>
        <span className={`wf-pill wf-pill--${isExpired && status === 'pending' ? 'negative' : status === 'approved' ? 'positive' : status === 'rejected' ? 'neutral' : 'notice'}`}>
          {status === 'pending' && isExpired ? 'Expired' : status.toUpperCase()}
        </span>
      </div>

      <h3 className="wf-card__title">{actionType}</h3>
      <p className="wf-meta-caption">
        Target: <strong>{targetLabel}</strong>
        {targetRevision ? ` (rev ${targetRevision})` : ''}
      </p>

      <dl className="wf-meta-grid">
        <div>
          <dt>Intent ID</dt>
          <dd className="wf-mono wf-truncate">{intentId}</dd>
        </div>
        <div>
          <dt>Principal</dt>
          <dd className="wf-mono wf-truncate">{principalId}</dd>
        </div>
        <div>
          <dt>Expires In</dt>
          <dd className={isExpired ? 'wf-text-danger' : 'wf-mono'}>
            {expiresMs > 0 ? formatRemaining(expiresMs, nowMs) : expiresAt}
          </dd>
        </div>
        <div>
          <dt>Params SHA-256</dt>
          <dd className="wf-mono wf-truncate">{paramsSha256.slice(0, 18)}…</dd>
        </div>
      </dl>

      <figure className="wf-code-figure">
        <figcaption id={paramsCaptionId} className="wf-meta-caption">
          Canonical immutable parameters
        </figcaption>
        <pre
          role="region"
          aria-labelledby={paramsCaptionId}
          tabIndex={0}
          className="wf-code-block"
        >
          <code>{serializedParams}</code>
        </pre>
      </figure>

      <details className="wf-details">
        <summary>Verification Binding (Nonce &amp; Full Hash)</summary>
        <dl className="wf-details__list">
          <dt>CSPRNG Nonce</dt>
          <dd className="wf-mono wf-break-all">{nonce}</dd>
          <dt>Full params_sha256</dt>
          <dd className="wf-mono wf-break-all">{paramsSha256}</dd>
        </dl>
      </details>

      {isExpired && status === 'pending' && (
        <p className="wf-alert-inline wf-alert-inline--danger" role="alert">
          <WarningIcon size={14} />
          <span>This approval intent expired and can no longer be executed.</span>
        </p>
      )}

      <div className="wf-card__actions">
        <button
          type="button"
          className="wf-btn wf-btn--primary"
          disabled={!canAct}
          onClick={() => void handleDecision('approve')}
        >
          <CheckIcon size={14} />
          Approve Action
        </button>
        <button
          type="button"
          className="wf-btn wf-btn--danger"
          disabled={status !== 'pending' || submitting}
          onClick={() => void handleDecision('reject')}
        >
          <CloseIcon size={14} />
          Reject
        </button>
      </div>
    </article>
  );
};
