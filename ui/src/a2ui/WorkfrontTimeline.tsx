import React, { useMemo, useState } from 'react';
import type { WorkfrontTimelineProps } from './schemas';
import { ConditionLight } from './ConditionLight';
import { formatShortDate } from './security';

function toPct(ts: number, start: number, span: number): number {
  if (span <= 0) return 0;
  return Math.max(0, Math.min(100, ((ts - start) / span) * 100));
}

/**
 * Deterministic Gantt/milestone timeline comparing Planned vs Projected date spans,
 * today marker, critical-path overdue callouts, and an accessible semantic table view.
 */
export const WorkfrontTimeline: React.FC<WorkfrontTimelineProps> = ({
  title,
  rangeStart,
  rangeEnd,
  today,
  entries,
}) => {
  const [showTable, setShowTable] = useState(false);

  const bounds = useMemo(() => {
    const start = Date.parse(rangeStart);
    const end = Date.parse(rangeEnd);
    const safeStart = Number.isFinite(start) ? start : Date.now();
    const safeEnd = Number.isFinite(end) && end > safeStart ? end : safeStart + 30 * 86_400_000;
    return { start: safeStart, end: safeEnd, span: safeEnd - safeStart };
  }, [rangeStart, rangeEnd]);

  const todayPct = useMemo(() => {
    if (!today) return null;
    const t = Date.parse(today);
    if (!Number.isFinite(t) || t < bounds.start || t > bounds.end) return null;
    return toPct(t, bounds.start, bounds.span);
  }, [today, bounds]);

  return (
    <section className="wf-card wf-timeline" aria-label={title}>
      <div className="wf-timeline__header">
        <div>
          <h3 className="wf-card__title">{title}</h3>
          <p className="wf-meta-caption">
            {formatShortDate(rangeStart)} – {formatShortDate(rangeEnd)}
            {today ? ` · Today: ${formatShortDate(today)}` : ''}
          </p>
        </div>

        <button
          type="button"
          className="wf-btn wf-btn--ghost wf-btn--sm"
          aria-pressed={showTable}
          onClick={() => setShowTable((prev) => !prev)}
        >
          {showTable ? 'Show Gantt View' : 'Show Data Table'}
        </button>
      </div>

      <div className="wf-timeline__legend" aria-hidden="true">
        <span className="wf-legend-item">
          <span className="wf-legend-swatch wf-legend-swatch--planned" />
          Planned
        </span>
        <span className="wf-legend-item">
          <span className="wf-legend-swatch wf-legend-swatch--projected" />
          Projected
        </span>
        {todayPct !== null && (
          <span className="wf-legend-item">
            <span className="wf-legend-swatch wf-legend-swatch--today" />
            Today
          </span>
        )}
      </div>

      {showTable ? (
        <div role="region" aria-label={`${title} schedule data`} tabIndex={0} className="wf-table-wrapper">
          <table className="wf-table">
            <caption className="visually-hidden">{title} planned and projected dates</caption>
            <thead>
              <tr>
                <th scope="col">Item</th>
                <th scope="col">Condition</th>
                <th scope="col">Planned Start</th>
                <th scope="col">Planned End</th>
                <th scope="col">Projected End</th>
                <th scope="col">Status</th>
              </tr>
            </thead>
            <tbody>
              {entries.map((entry) => (
                <tr key={entry.id}>
                  <th scope="row">{entry.label}</th>
                  <td>
                    <ConditionLight condition={entry.condition} compact />
                  </td>
                  <td>{formatShortDate(entry.plannedStart)}</td>
                  <td>{formatShortDate(entry.plannedEnd)}</td>
                  <td>{formatShortDate(entry.projectedEnd ?? entry.plannedEnd)}</td>
                  <td>{entry.overdue ? 'Overdue' : entry.milestone ? 'Milestone' : 'Scheduled'}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : (
        <div className="wf-gantt" role="list" aria-label={`${title} bars`}>
          {entries.map((entry) => {
            const pStart = toPct(Date.parse(entry.plannedStart) || bounds.start, bounds.start, bounds.span);
            const pEnd = toPct(Date.parse(entry.plannedEnd) || bounds.end, bounds.start, bounds.span);
            const plannedWidth = Math.max(entry.milestone ? 1.5 : 2, pEnd - pStart);

            const projStartTs = Date.parse(entry.projectedStart ?? entry.plannedStart) || bounds.start;
            const projEndTs = Date.parse(entry.projectedEnd ?? entry.plannedEnd) || bounds.end;
            const projStart = toPct(projStartTs, bounds.start, bounds.span);
            const projEnd = toPct(projEndTs, bounds.start, bounds.span);
            const projWidth = Math.max(entry.milestone ? 1.5 : 2, projEnd - projStart);

            return (
              <div key={entry.id} role="listitem" className="wf-gantt__row">
                <div className="wf-gantt__label-col">
                  <div className="wf-gantt__title-line">
                    <span className="wf-truncate">{entry.label}</span>
                    {entry.overdue && <span className="wf-overdue-chip">Overdue</span>}
                  </div>
                  <div className="wf-gantt__meta-line">
                    {entry.refNumber && <span className="wf-mono">#{entry.refNumber}</span>}
                    <ConditionLight condition={entry.condition} compact />
                  </div>
                </div>

                <div className="wf-gantt__track">
                  {todayPct !== null && (
                    <div
                      className="wf-gantt__today"
                      style={{ insetInlineStart: `${todayPct}%` }}
                      aria-hidden="true"
                    />
                  )}
                  <div
                    className="wf-gantt__bar wf-gantt__bar--planned"
                    style={{ insetInlineStart: `${pStart}%`, inlineSize: `${plannedWidth}%` }}
                    aria-hidden="true"
                  />
                  <div
                    className={`wf-gantt__bar wf-gantt__bar--projected wf-gantt__bar--${entry.condition.toLowerCase()} ${entry.milestone ? 'wf-gantt__bar--milestone' : ''}`}
                    style={{ insetInlineStart: `${projStart}%`, inlineSize: `${projWidth}%` }}
                    aria-hidden="true"
                  />
                  <span className="visually-hidden">
                    Planned {formatShortDate(entry.plannedStart)} to {formatShortDate(entry.plannedEnd)}.
                    Projected {formatShortDate(entry.projectedStart ?? entry.plannedStart)} to{' '}
                    {formatShortDate(entry.projectedEnd ?? entry.plannedEnd)}.
                    {entry.overdue ? ' Overdue.' : ''}
                  </span>
                </div>
              </div>
            );
          })}
        </div>
      )}
    </section>
  );
};
