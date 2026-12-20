import React from 'react';
import type { WorkfrontSummaryBarProps } from './schemas';
import { formatTimestamp } from './security';

interface Props extends WorkfrontSummaryBarProps {
  onAction?: (actionName: string, context: Record<string, unknown>) => void;
}

export const WorkfrontSummaryBar: React.FC<Props> = ({
  title,
  plannedHours,
  actualHours,
  metrics,
  activeFilterKey,
  lastVerifiedSync,
  onAction,
}) => {
  const hasHours = typeof plannedHours === 'number' && typeof actualHours === 'number';
  const hoursDelta = hasHours ? actualHours - plannedHours : 0;

  return (
    <section className="wf-card wf-summary-bar" aria-label={title}>
      <div className="wf-summary-bar__header">
        <h3 className="wf-card__title">{title}</h3>
        <div className="wf-summary-bar__meta">
          {hasHours && (
            <span className="wf-hours-pill">
              <strong>Hours:</strong> {actualHours.toLocaleString()} actual /{' '}
              {plannedHours.toLocaleString()} planned{' '}
              <span className={hoursDelta > 0 ? 'wf-text-danger' : 'wf-text-muted'}>
                ({hoursDelta > 0 ? '+' : ''}
                {hoursDelta.toFixed(1)}h)
              </span>
            </span>
          )}
          {lastVerifiedSync && (
            <span className="wf-meta-caption">
              Verified {formatTimestamp(lastVerifiedSync)}
            </span>
          )}
        </div>
      </div>

      <div className="wf-summary-bar__grid">
        {metrics.map((metric) => {
          const isActive = activeFilterKey === metric.filterKey && Boolean(metric.filterKey);
          const interactive = Boolean(metric.filterKey && onAction);
          const inner = (
            <>
              <span className="wf-kpi__label">{metric.label}</span>
              <span className="wf-kpi__value">{metric.value}</span>
              {metric.sublabel && <span className="wf-kpi__sublabel">{metric.sublabel}</span>}
            </>
          );

          if (interactive) {
            return (
              <button
                key={metric.id}
                type="button"
                className={`wf-kpi wf-kpi--button wf-kpi--${metric.tone} ${isActive ? 'wf-kpi--active' : ''}`}
                aria-pressed={isActive}
                onClick={() =>
                  onAction?.('filter_worklist', {
                    filterKey: metric.filterKey,
                    metricId: metric.id,
                  })
                }
              >
                {inner}
              </button>
            );
          }

          return (
            <div key={metric.id} className={`wf-kpi wf-kpi--${metric.tone}`}>
              {inner}
            </div>
          );
        })}
      </div>
    </section>
  );
};
