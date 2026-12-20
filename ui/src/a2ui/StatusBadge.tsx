import React from 'react';
import type { StatusBadgeProps } from './schemas';

/**
 * Spectrum StatusBadge primitive driven by normalized Workfront metadata
 * (dynamic tenant/group custom statuses via WorkfrontMetadataAdapter).
 */
export const StatusBadge: React.FC<StatusBadgeProps> = ({
  code,
  label,
  equatesWith,
  tone = 'neutral',
}) => {
  return (
    <span
      className={`wf-status-badge wf-status-badge--${tone}`}
      data-status-code={code}
      data-equates-with={equatesWith ?? undefined}
    >
      <span className="wf-status-badge__label">{label}</span>
      <span className="visually-hidden"> ({code})</span>
    </span>
  );
};
