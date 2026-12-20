import React from 'react';
import type { FreshnessHealth, FreshnessState } from '../lib/types';
import { formatTimestamp } from '../a2ui/security';
import { BellIcon, CheckIcon, LockIcon, RefreshIcon, WarningIcon } from '../a2ui/icons';

interface FreshnessStripProps {
  freshness: FreshnessState;
  offlineReadOnly: boolean;
  sseState: 'connecting' | 'open' | 'reconnecting' | 'closed';
  unreadAlertCount: number;
  refreshing: boolean;
  onRefresh: () => void | Promise<void>;
  onOpenAlerts: () => void;
}

const HEALTH_META: Record<FreshnessHealth, { label: string; tone: string }> = {
  fresh: { label: 'Live (1m poll)', tone: 'positive' },
  syncing: { label: 'Syncing...', tone: 'accent' },
  stale: { label: 'Stale Cache', tone: 'notice' },
  degraded: { label: 'Degraded', tone: 'negative' },
  offline_ro: { label: 'Offline Read-Only', tone: 'negative' },
};

export const FreshnessStrip: React.FC<FreshnessStripProps> = ({
  freshness,
  offlineReadOnly,
  sseState,
  unreadAlertCount,
  refreshing,
  onRefresh,
  onOpenAlerts,
}) => {
  const effectiveHealth: FreshnessHealth = offlineReadOnly ? 'offline_ro' : freshness.health;
  const meta = HEALTH_META[effectiveHealth];

  return (
    <header className="pp-freshness-strip" aria-label="Sync freshness and alerts">
      <div className="pp-freshness-strip__status">
        <span className={`wf-pill wf-pill--${meta.tone}`}>
          {effectiveHealth === 'fresh' ? (
            <CheckIcon size={12} />
          ) : effectiveHealth === 'offline_ro' ? (
            <LockIcon size={12} />
          ) : (
            <WarningIcon size={12} />
          )}
          {meta.label}
        </span>

        <span className="wf-entity-tag">{freshness.syncTier}</span>

        <span className="pp-freshness-metric">
          <strong>Last Verified Sync:</strong>{' '}
          <time dateTime={freshness.lastVerifiedSync ?? undefined}>
            {formatTimestamp(freshness.lastVerifiedSync)}
          </time>
        </span>

        <span className="pp-freshness-metric">
          <strong>Upstream Freshness:</strong>{' '}
          <time dateTime={freshness.upstreamFreshness ?? undefined}>
            {formatTimestamp(freshness.upstreamFreshness)}
          </time>
        </span>

        {freshness.activeRecordCount !== null && (
          <span className="wf-meta-caption wf-mono">
            {freshness.activeRecordCount} rows
          </span>
        )}

        {sseState === 'reconnecting' && (
          <span className="wf-pill wf-pill--notice">Stream reconnecting</span>
        )}
      </div>

      <div className="pp-freshness-strip__actions">
        {freshness.warning && (
          <span className="wf-meta-caption wf-text-danger">{freshness.warning}</span>
        )}

        <button
          type="button"
          className="wf-btn wf-btn--ghost wf-btn--sm"
          disabled={refreshing || offlineReadOnly}
          onClick={() => void onRefresh()}
        >
          <RefreshIcon size={13} />
          Sync Now
        </button>

        <button
          type="button"
          className="wf-btn wf-btn--secondary wf-btn--sm"
          onClick={onOpenAlerts}
          aria-label={`Proactive Alerts, ${unreadAlertCount} unread`}
        >
          <BellIcon size={14} />
          Alerts
          {unreadAlertCount > 0 && (
            <span className="pp-unread-badge" aria-hidden="true">
              {unreadAlertCount}
            </span>
          )}
        </button>
      </div>
    </header>
  );
};
