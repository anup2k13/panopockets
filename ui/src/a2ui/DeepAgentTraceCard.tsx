import React from 'react';
import type { DeepAgentTraceCardProps } from './schemas';
import { ExternalLinkIcon } from './icons';
import { formatTimestamp, sanitizeAllowedLinkUrl } from './security';

interface Props extends DeepAgentTraceCardProps {
  allowedLinkOrigins?: readonly string[];
  onCancel?: (runId: string) => void | Promise<void>;
}

const STEP_LABEL: Record<DeepAgentTraceCardProps['steps'][number]['state'], string> = {
  pending: 'Pending',
  running: 'Running',
  completed: 'Done',
  failed: 'Failed',
  cancelled: 'Cancelled',
};

/**
 * Live resumable progress card for Remote Main DeepAgent escalations.
 * Never displays raw hidden system prompts.
 */
export const DeepAgentTraceCard: React.FC<Props> = ({
  runId,
  status,
  lastEventId,
  startedAt,
  updatedAt,
  steps,
  citations,
  summary,
  reconnectCount = 0,
  allowedLinkOrigins,
  onCancel,
}) => {
  const isActive = status === 'queued' || status === 'running' || status === 'reconnecting';

  return (
    <article className="wf-card wf-trace-card" data-run-id={runId}>
      <div className="wf-card__header-row">
        <div>
          <p className="wf-meta-caption wf-mono">
            Main DeepAgent Run · {runId}
          </p>
          <h3 className="wf-card__title">Remote Escalation Trace</h3>
        </div>
        <span className={`wf-pill wf-pill--${status === 'completed' ? 'positive' : status === 'failed' ? 'negative' : status === 'reconnecting' ? 'notice' : 'accent'}`}>
          {status.toUpperCase()}
        </span>
      </div>

      <dl className="wf-meta-grid">
        <div>
          <dt>Started</dt>
          <dd>{formatTimestamp(startedAt)}</dd>
        </div>
        <div>
          <dt>Last Update</dt>
          <dd>{formatTimestamp(updatedAt ?? startedAt)}</dd>
        </div>
        <div>
          <dt>Last-Event-ID</dt>
          <dd className="wf-mono wf-truncate">{lastEventId ?? '—'}</dd>
        </div>
        <div>
          <dt>Reconnects</dt>
          <dd>{reconnectCount}</dd>
        </div>
      </dl>

      {steps.length > 0 && (
        <ol className="wf-trace-steps">
          {steps.map((step) => (
            <li key={step.stepId} className={`wf-trace-step wf-trace-step--${step.state}`}>
              <div className="wf-trace-step__row">
                <span className="wf-trace-step__state">{STEP_LABEL[step.state]}</span>
                <span className="wf-trace-step__label">{step.label}</span>
                {typeof step.durationMs === 'number' && (
                  <span className="wf-meta-caption wf-mono">{step.durationMs} ms</span>
                )}
              </div>
              {step.detail && <p className="wf-meta-caption">{step.detail}</p>}
            </li>
          ))}
        </ol>
      )}

      {summary && (
        <div className="wf-note-box">
          <strong>Result Summary:</strong> {summary}
        </div>
      )}

      {citations.length > 0 && (
        <div className="wf-section-block">
          <h4 className="wf-subheading">Evidence Citations</h4>
          <ul className="wf-citation-list">
            {citations.map((cit) => {
              const safeUrl = sanitizeAllowedLinkUrl(cit.url, allowedLinkOrigins);
              return (
                <li key={cit.id}>
                  <span className="wf-entity-tag">{cit.source}</span>{' '}
                  {safeUrl ? (
                    <a
                      href={safeUrl}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="wf-external-link"
                    >
                      {cit.label}
                      <ExternalLinkIcon size={12} />
                    </a>
                  ) : (
                    <span>{cit.label}</span>
                  )}
                </li>
              );
            })}
          </ul>
        </div>
      )}

      {isActive && onCancel && (
        <div className="wf-card__actions">
          <button
            type="button"
            className="wf-btn wf-btn--danger"
            onClick={() => void onCancel(runId)}
          >
            Cancel Escalation Run
          </button>
        </div>
      )}
    </article>
  );
};
