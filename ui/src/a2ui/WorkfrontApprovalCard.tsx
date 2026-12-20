import React from 'react';
import type { WorkfrontApprovalCardProps } from './schemas';
import { StatusBadge } from './StatusBadge';
import { ExternalLinkIcon, LockIcon } from './icons';
import { formatShortDate, sanitizeAllowedLinkUrl } from './security';

interface Props extends WorkfrontApprovalCardProps {
  allowedLinkOrigins?: readonly string[];
}

/**
 * Pending Workfront approval card (read-only corporate connector in v1).
 * Mock HITL approval mutations are executed exclusively via daemon-authored ActionApprovalCard.
 */
export const WorkfrontApprovalCard: React.FC<Props> = ({
  approvalId,
  targetType,
  targetRefNumber,
  targetName,
  approverRole,
  requesterName,
  decisionDeadline,
  stage,
  status,
  reviewSummary,
  readOnlyNotice = 'Read-only in v1 live connectors. Mock approval execution uses daemon-signed ActionApprovalCard.',
  workfrontUrl,
  allowedLinkOrigins,
}) => {
  const safeHref = sanitizeAllowedLinkUrl(workfrontUrl, allowedLinkOrigins);

  return (
    <article className="wf-card wf-approval-card" data-approval-id={approvalId}>
      <div className="wf-card__header-row">
        <div>
          <p className="wf-meta-caption">
            <span className="wf-entity-tag">{targetType}</span> ·{' '}
            <span className="wf-mono">Ref #{targetRefNumber}</span>
            {stage ? ` · ${stage}` : ''}
          </p>
          <h3 className="wf-card__title">
            {safeHref ? (
              <a
                href={safeHref}
                target="_blank"
                rel="noopener noreferrer"
                className="wf-external-link"
              >
                {targetName}
                <ExternalLinkIcon size={12} />
                <span className="visually-hidden"> (opens in Workfront)</span>
              </a>
            ) : (
              targetName
            )}
          </h3>
        </div>
        <StatusBadge {...status} />
      </div>

      <dl className="wf-meta-grid">
        <div>
          <dt>Approver Role</dt>
          <dd>{approverRole}</dd>
        </div>
        <div>
          <dt>Requested By</dt>
          <dd>{requesterName}</dd>
        </div>
        <div>
          <dt>Decision Deadline</dt>
          <dd>{formatShortDate(decisionDeadline)}</dd>
        </div>
      </dl>

      {reviewSummary && <p className="wf-note-box">{reviewSummary}</p>}

      <p className="wf-readonly-banner">
        <LockIcon size={13} />
        <span>{readOnlyNotice}</span>
      </p>
    </article>
  );
};
