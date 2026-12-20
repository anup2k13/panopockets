import React, { useId } from 'react';
import type { WorkfrontProjectCardProps } from './schemas';
import { ConditionLight } from './ConditionLight';
import { StatusBadge } from './StatusBadge';
import { ExternalLinkIcon } from './icons';
import { formatShortDate, safeInitials, sanitizeAllowedLinkUrl } from './security';

interface Props extends WorkfrontProjectCardProps {
  allowedLinkOrigins?: readonly string[];
  onAction?: (actionName: string, context: Record<string, unknown>) => void;
}

export const WorkfrontProjectCard: React.FC<Props> = ({
  projectId,
  refNumber,
  name,
  portfolioName,
  programName,
  ownerName,
  condition,
  conditionLabel,
  status,
  percentComplete,
  plannedCompletionDate,
  projectedCompletionDate,
  varianceDays,
  plannedHours,
  actualHours,
  riskNote,
  workfrontUrl,
  allowedLinkOrigins,
  onAction,
}) => {
  const progressId = useId();
  const safeHref = sanitizeAllowedLinkUrl(workfrontUrl, allowedLinkOrigins);
  const clampedPct = Math.max(0, Math.min(100, Math.round(percentComplete)));
  const computedVariance = typeof varianceDays === 'number' ? varianceDays : 0;
  const varianceTone =
    computedVariance > 0 ? 'negative' : computedVariance < 0 ? 'positive' : 'neutral';
  const varianceLabel =
    computedVariance > 0
      ? `+${computedVariance}d slip`
      : computedVariance < 0
        ? `${computedVariance}d early`
        : 'On schedule';

  return (
    <article className="wf-card wf-project-card" data-project-id={projectId}>
      <div className="wf-project-card__breadcrumb">
        {portfolioName && <span>{portfolioName}</span>}
        {portfolioName && programName && <span aria-hidden="true"> / </span>}
        {programName && <span>{programName}</span>}
        <span className="wf-ref-chip">Ref #{refNumber}</span>
      </div>

      <div className="wf-project-card__header">
        <div className="wf-project-card__title-group">
          <h3 className="wf-card__title">
            {safeHref ? (
              <a
                href={safeHref}
                target="_blank"
                rel="noopener noreferrer"
                className="wf-external-link"
              >
                {name}
                <ExternalLinkIcon size={12} />
                <span className="visually-hidden"> (opens in Workfront)</span>
              </a>
            ) : (
              name
            )}
          </h3>
          <div className="wf-project-card__owner">
            <span className="wf-avatar" aria-hidden="true">
              {safeInitials(ownerName)}
            </span>
            <span>Owner: {ownerName}</span>
          </div>
        </div>

        <div className="wf-project-card__badges">
          <ConditionLight condition={condition} label={conditionLabel} />
          <StatusBadge {...status} />
        </div>
      </div>

      <div className="wf-progress-row">
        <label htmlFor={progressId} className="wf-progress-row__label">
          Completion
        </label>
        <progress id={progressId} className="wf-progress" value={clampedPct} max={100}>
          {clampedPct}%
        </progress>
        <span className="wf-progress-row__pct">{clampedPct}%</span>
      </div>

      <dl className="wf-meta-grid">
        <div>
          <dt>Planned Completion</dt>
          <dd>{formatShortDate(plannedCompletionDate)}</dd>
        </div>
        <div>
          <dt>Projected Completion</dt>
          <dd>{formatShortDate(projectedCompletionDate)}</dd>
        </div>
        <div>
          <dt>Variance</dt>
          <dd>
            <span className={`wf-variance-badge wf-variance-badge--${varianceTone}`}>
              {varianceLabel}
            </span>
          </dd>
        </div>
        {(typeof plannedHours === 'number' || typeof actualHours === 'number') && (
          <div>
            <dt>Hours (Act / Plan)</dt>
            <dd>
              {actualHours?.toLocaleString() ?? '—'} / {plannedHours?.toLocaleString() ?? '—'} h
            </dd>
          </div>
        )}
      </dl>

      {riskNote && (
        <p className="wf-note-box">
          <strong>Risk Note:</strong> {riskNote}
        </p>
      )}

      {onAction && (
        <div className="wf-card__actions">
          <button
            type="button"
            className="wf-btn wf-btn--secondary"
            onClick={() =>
              onAction('inspect_project', { projectId, refNumber, name })
            }
          >
            Inspect Work Items
          </button>
        </div>
      )}
    </article>
  );
};
