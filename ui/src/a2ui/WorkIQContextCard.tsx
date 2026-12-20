import React from 'react';
import type { WorkIQContextCardProps } from './schemas';
import { ExternalLinkIcon, WarningIcon } from './icons';
import { formatTimestamp, sanitizeAllowedLinkUrl } from './security';

interface Props extends WorkIQContextCardProps {
  allowedLinkOrigins?: readonly string[];
}

const ITEM_KIND_LABEL: Record<WorkIQContextCardProps['items'][number]['kind'], string> = {
  outlook_email: 'Outlook Email',
  calendar_event: 'Calendar Event',
  teams_thread: 'Teams Thread',
  sharepoint_doc: 'SharePoint Doc',
};

/**
 * Cited Microsoft Work IQ context summary.
 * Always badges provenance as M365_WORKIQ and marks inbound content Untrusted.
 */
export const WorkIQContextCard: React.FC<Props> = ({
  title,
  querySummary,
  items,
  source,
  allowedLinkOrigins,
}) => {
  return (
    <section className="wf-card wf-workiq-card" aria-label={title}>
      <div className="wf-card__header-row">
        <div>
          <h3 className="wf-card__title">{title}</h3>
          {querySummary && <p className="wf-meta-caption">{querySummary}</p>}
        </div>
        <div className="wf-badge-group">
          <span className="wf-entity-tag">{source}</span>
          <span className="wf-taint-chip">
            <WarningIcon size={12} />
            Untrusted external content
          </span>
        </div>
      </div>

      <ul className="wf-workiq-list">
        {items.map((item) => {
          const safeUrl = sanitizeAllowedLinkUrl(item.sourceUrl, allowedLinkOrigins);
          return (
            <li key={item.id} className="wf-workiq-item">
              <div className="wf-workiq-item__head">
                <span className="wf-pill wf-pill--info">{ITEM_KIND_LABEL[item.kind]}</span>
                <span className="wf-pill wf-pill--neutral">{item.classification}</span>
                <time dateTime={item.timestamp} className="wf-meta-caption wf-ml-auto">
                  {formatTimestamp(item.timestamp)}
                </time>
              </div>
              <h4 className="wf-workiq-item__title">
                {safeUrl ? (
                  <a
                    href={safeUrl}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="wf-external-link"
                  >
                    {item.title}
                    <ExternalLinkIcon size={12} />
                    <span className="visually-hidden"> (opens in Microsoft 365)</span>
                  </a>
                ) : (
                  item.title
                )}
              </h4>
              {item.senderOrAuthor && (
                <p className="wf-meta-caption">From: {item.senderOrAuthor}</p>
              )}
              <blockquote className="wf-workiq-excerpt">{item.excerpt}</blockquote>
            </li>
          );
        })}
      </ul>
    </section>
  );
};
