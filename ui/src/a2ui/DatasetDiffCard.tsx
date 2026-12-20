import React from 'react';
import type { DatasetDiffCardProps } from './schemas';
import { formatTimestamp } from './security';

const KIND_META: Record<
  DatasetDiffCardProps['entries'][number]['kind'],
  { label: string; tone: string }
> = {
  CREATED: { label: 'Created', tone: 'positive' },
  UPDATED: { label: 'Updated', tone: 'accent' },
  TOMBSTONE: { label: 'Removed (Tombstone)', tone: 'negative' },
};

/**
 * Compact delta timeline displaying T1/T2/T3 sync changes and freshness timestamps.
 */
export const DatasetDiffCard: React.FC<DatasetDiffCardProps> = ({
  title,
  lastVerifiedSync,
  upstreamFreshness,
  entries,
}) => {
  return (
    <section className="wf-card wf-diff-card" aria-label={title}>
      <div className="wf-card__header-row">
        <h3 className="wf-card__title">{title}</h3>
        <div className="wf-diff-card__freshness">
          <span className="wf-meta-caption">
            Verified: <time dateTime={lastVerifiedSync}>{formatTimestamp(lastVerifiedSync)}</time>
          </span>
          {upstreamFreshness && (
            <span className="wf-meta-caption">
              Upstream: <time dateTime={upstreamFreshness}>{formatTimestamp(upstreamFreshness)}</time>
            </span>
          )}
        </div>
      </div>

      {entries.length === 0 ? (
        <p className="wf-meta-caption">No dataset changes detected in the latest sync window.</p>
      ) : (
        <ol className="wf-diff-list">
          {entries.map((entry) => {
            const meta = KIND_META[entry.kind];
            return (
              <li key={entry.id} className={`wf-diff-item wf-diff-item--${entry.kind.toLowerCase()}`}>
                <div className="wf-diff-item__head">
                  <span className={`wf-pill wf-pill--${meta.tone}`}>{meta.label}</span>
                  <span className="wf-entity-tag">{entry.syncTier}</span>
                  <span className="wf-mono wf-meta-caption">
                    {entry.dataset}
                    {entry.refNumber ? ` #${entry.refNumber}` : ''}
                  </span>
                  <time dateTime={entry.detectedAt} className="wf-meta-caption wf-ml-auto">
                    {formatTimestamp(entry.detectedAt)}
                  </time>
                </div>
                <p className="wf-diff-item__label">{entry.label}</p>
                {entry.reason && <p className="wf-meta-caption">{entry.reason}</p>}
                {entry.fieldChanges.length > 0 && (
                  <ul className="wf-diff-fields">
                    {entry.fieldChanges.map((fc, idx) => (
                      <li key={idx} className="wf-mono">
                        {fc}
                      </li>
                    ))}
                  </ul>
                )}
              </li>
            );
          })}
        </ol>
      )}
    </section>
  );
};
