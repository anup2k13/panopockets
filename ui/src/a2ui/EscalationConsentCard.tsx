import React, { useId, useState } from 'react';
import type { EscalationConsentCardProps } from './schemas';
import { CheckIcon, CloseIcon, ShieldIcon, WarningIcon } from './icons';
import { formatBytes, formatTimestamp } from './security';

interface Props extends EscalationConsentCardProps {
  onConsent?: (decision: {
    envelopeId: string;
    nonce: string;
    payloadSha256: string;
    decision: 'approve' | 'reject';
  }) => void | Promise<void>;
}

/**
 * Daemon-authored 3-point Main DeepAgent escalation privacy consent card (PLAN.md §8.3).
 * User consent CANNOT override policy DLP blocks (dlpBlocked=true disables Approve).
 */
export const EscalationConsentCard: React.FC<Props> = ({
  envelopeId,
  nonce,
  payloadSha256,
  destination,
  goalSummary,
  totalBytes,
  maxBytes,
  tainted,
  dlpBlocked,
  dlpBlockReason,
  sources,
  redactedPayloadPreview,
  expiresAt,
  status,
  onConsent,
}) => {
  const payloadCaptionId = useId();
  const [submitting, setSubmitting] = useState(false);

  const canApprove = status === 'pending' && !dlpBlocked && !submitting;

  const submit = async (decision: 'approve' | 'reject') => {
    if (!onConsent || submitting) return;
    if (decision === 'approve' && dlpBlocked) return;
    setSubmitting(true);
    try {
      await onConsent({ envelopeId, nonce, payloadSha256, decision });
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <article
      className="wf-card wf-card--trusted wf-escalation-card"
      data-envelope-id={envelopeId}
      data-tainted={tainted ? 'true' : 'false'}
      data-dlp-blocked={dlpBlocked ? 'true' : 'false'}
    >
      <div className="wf-trust-strip">
        <ShieldIcon size={14} />
        <span>
          <strong>Escalation Privacy Gate</strong> → {destination}
        </span>
        <span className={`wf-pill wf-pill--${dlpBlocked ? 'negative' : tainted ? 'notice' : 'accent'}`}>
          {dlpBlocked ? 'DLP BLOCKED' : tainted ? 'Tainted Turn · Explicit Consent' : status.toUpperCase()}
        </span>
      </div>

      <h3 className="wf-card__title">Review Outgoing Envelope</h3>
      <p className="wf-note-box">
        <strong>Goal Summary:</strong> {goalSummary}
      </p>

      {dlpBlocked && (
        <p className="wf-alert-inline wf-alert-inline--danger" role="alert">
          <WarningIcon size={14} />
          <span>
            <strong>Blocked by Data Loss Prevention:</strong>{' '}
            {dlpBlockReason ?? 'Confidential or restricted content cannot be escalated. User consent cannot override DLP.'}
          </span>
        </p>
      )}

      {!dlpBlocked && tainted && (
        <p className="wf-alert-inline wf-alert-inline--warning">
          <WarningIcon size={14} />
          <span>
            This turn ingested untrusted external content. Fresh explicit confirmation is required before escalating.
          </span>
        </p>
      )}

      <dl className="wf-meta-grid">
        <div>
          <dt>Destination</dt>
          <dd>{destination}</dd>
        </div>
        <div>
          <dt>Envelope Size</dt>
          <dd className={totalBytes > maxBytes ? 'wf-text-danger' : undefined}>
            {formatBytes(totalBytes)} / {formatBytes(maxBytes)} cap
          </dd>
        </div>
        <div>
          <dt>Payload SHA-256</dt>
          <dd className="wf-mono wf-truncate">{payloadSha256.slice(0, 18)}…</dd>
        </div>
        <div>
          <dt>Consent Expires</dt>
          <dd>{formatTimestamp(expiresAt)}</dd>
        </div>
      </dl>

      <div className="wf-section-block">
        <h4 className="wf-subheading">Included Sources ({sources.length})</h4>
        <ul className="wf-source-list">
          {sources.map((src) => (
            <li key={`${src.source}-${src.resourceId}`} className="wf-source-item">
              <div className="wf-source-item__main">
                <span className="wf-entity-tag">{src.source}</span>
                <span className="wf-truncate">{src.label}</span>
              </div>
              <div className="wf-source-item__badges">
                <span className={`wf-pill wf-pill--${src.classification === 'CONFIDENTIAL' || src.classification === 'RESTRICTED' ? 'negative' : 'neutral'}`}>
                  {src.classification}
                </span>
                {!src.trusted && <span className="wf-taint-chip">Untrusted</span>}
                <span className="wf-meta-caption wf-mono">{formatBytes(src.bytes)}</span>
              </div>
            </li>
          ))}
        </ul>
      </div>

      <details className="wf-details" open>
        <summary>Exact Outgoing Redacted Payload Preview</summary>
        <figure className="wf-code-figure">
          <figcaption id={payloadCaptionId} className="visually-hidden">
            Redacted JSON envelope sent to {destination}
          </figcaption>
          <pre
            role="region"
            aria-labelledby={payloadCaptionId}
            tabIndex={0}
            className="wf-code-block"
          >
            <code>{redactedPayloadPreview}</code>
          </pre>
        </figure>
      </details>

      <div className="wf-card__actions">
        <button
          type="button"
          className="wf-btn wf-btn--primary"
          disabled={!canApprove}
          onClick={() => void submit('approve')}
        >
          <CheckIcon size={14} />
          Approve &amp; Escalate
        </button>
        <button
          type="button"
          className="wf-btn wf-btn--danger"
          disabled={(status !== 'pending' && status !== 'blocked') || submitting}
          onClick={() => void submit('reject')}
        >
          <CloseIcon size={14} />
          Cancel Escalation
        </button>
      </div>
    </article>
  );
};
