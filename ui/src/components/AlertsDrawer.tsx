import React, { useEffect, useId, useRef } from 'react';
import type { ProactiveAlert } from '../lib/types';
import { formatTimestamp } from '../a2ui/security';
import { CheckIcon, CloseIcon, WarningIcon } from '../a2ui/icons';

interface AlertsDrawerProps {
  open: boolean;
  alerts: ProactiveAlert[];
  onClose: () => void;
  onAcknowledge: (alertId: string) => void | Promise<void>;
  onOpenThread?: (threadId: string) => void;
}

const SEVERITY_TONE: Record<ProactiveAlert['severity'], string> = {
  info: 'info',
  warning: 'notice',
  critical: 'negative',
};

/**
 * Proactive Alerts Drawer implemented with native modal <dialog>.
 * Displays deterministic Stage-1 HEARTBEAT rule alerts.
 */
export const AlertsDrawer: React.FC<AlertsDrawerProps> = ({
  open,
  alerts,
  onClose,
  onAcknowledge,
  onOpenThread,
}) => {
  const titleId = useId();
  const dialogRef = useRef<HTMLDialogElement | null>(null);
  const pressedOutsideRef = useRef(false);

  useEffect(() => {
    const dialog = dialogRef.current;
    if (!dialog) return;
    if (open) {
      if (!dialog.open && typeof dialog.showModal === 'function') {
        dialog.showModal();
      }
    } else if (dialog.open && typeof dialog.close === 'function') {
      dialog.close();
    }
  }, [open]);

  const isOutsideDialog = (e: React.PointerEvent<HTMLDialogElement>, dialog: HTMLDialogElement) => {
    const r = dialog.getBoundingClientRect();
    return e.clientX < r.left || e.clientX > r.right || e.clientY < r.top || e.clientY > r.bottom;
  };

  const unreadCount = alerts.filter((a) => !a.acknowledged).length;

  return (
    <dialog
      ref={dialogRef}
      className="pp-drawer"
      aria-labelledby={titleId}
      onCancel={(e) => {
        e.preventDefault();
        onClose();
      }}
      onClose={() => {
        if (open) onClose();
      }}
      onPointerDown={(e) => {
        if ('closedBy' in HTMLDialogElement.prototype) return;
        pressedOutsideRef.current = isOutsideDialog(e, e.currentTarget);
      }}
      onPointerUp={(e) => {
        if ('closedBy' in HTMLDialogElement.prototype) return;
        if (pressedOutsideRef.current && isOutsideDialog(e, e.currentTarget)) {
          onClose();
        }
        pressedOutsideRef.current = false;
      }}
      {...({ closedby: 'any' } as Record<string, string>)}
    >
      <div className="pp-drawer__header">
        <div>
          <h2 id={titleId} className="wf-dialog__title">
            Proactive Alerts
          </h2>
          <p className="wf-meta-caption">
            {unreadCount} unread · Deterministic HEARTBEAT monitoring
          </p>
        </div>
        <button
          type="button"
          className="wf-icon-btn"
          aria-label="Close proactive alerts drawer"
          onClick={onClose}
        >
          <CloseIcon size={16} />
        </button>
      </div>

      <div className="pp-drawer__body">
        {alerts.length === 0 ? (
          <p className="wf-meta-caption">No proactive alerts detected.</p>
        ) : (
          <ul className="pp-alert-list">
            {alerts.map((alert) => (
              <li
                key={alert.alertId}
                className={`pp-alert-item ${alert.acknowledged ? 'pp-alert-item--ack' : ''}`}
              >
                <div className="pp-alert-item__head">
                  <span className={`wf-pill wf-pill--${SEVERITY_TONE[alert.severity]}`}>
                    <WarningIcon size={12} />
                    {alert.severity.toUpperCase()}
                  </span>
                  <span className="wf-entity-tag">{alert.ruleId}</span>
                  <time dateTime={alert.detectedAt} className="wf-meta-caption wf-ml-auto">
                    {formatTimestamp(alert.detectedAt)}
                  </time>
                </div>

                <h3 className="pp-alert-item__title">
                  {alert.refNumber ? `#${alert.refNumber} · ` : ''}
                  {alert.title}
                </h3>
                <p className="pp-alert-item__summary">{alert.summary}</p>

                <div className="pp-alert-item__actions">
                  {alert.threadId && onOpenThread && (
                    <button
                      type="button"
                      className="wf-btn wf-btn--ghost wf-btn--sm"
                      onClick={() => {
                        onOpenThread(alert.threadId!);
                        onClose();
                      }}
                    >
                      Open Thread
                    </button>
                  )}
                  {!alert.acknowledged && (
                    <button
                      type="button"
                      className="wf-btn wf-btn--secondary wf-btn--sm"
                      onClick={() => void onAcknowledge(alert.alertId)}
                    >
                      <CheckIcon size={13} />
                      Acknowledge
                    </button>
                  )}
                </div>
              </li>
            ))}
          </ul>
        )}
      </div>
    </dialog>
  );
};
