import React, { useId, useMemo, useRef, useState } from 'react';
import type { WorkfrontWorkListProps, WorkListItem } from './schemas';
import { ConditionLight } from './ConditionLight';
import { StatusBadge } from './StatusBadge';
import { CloseIcon, ExternalLinkIcon, SortIcon } from './icons';
import { formatShortDate, sanitizeAllowedLinkUrl } from './security';

type SortKey =
  | 'refNumber'
  | 'name'
  | 'condition'
  | 'status'
  | 'priority'
  | 'plannedCompletionDate'
  | 'varianceDays'
  | 'assignee';

type SortDirection = 'ascending' | 'descending';

const CONDITION_RANK: Record<WorkListItem['condition'], number> = {
  UNKNOWN: 3,
  IN_TROUBLE: 0,
  AT_RISK: 1,
  ON_TARGET: 2,
};

const PRIORITY_RANK: Record<WorkListItem['priority'], number> = {
  Urgent: 0,
  High: 1,
  Normal: 2,
  Low: 3,
};

const collator = new Intl.Collator(undefined, { numeric: true, sensitivity: 'base' });

interface Props extends WorkfrontWorkListProps {
  allowedLinkOrigins?: readonly string[];
  onAction?: (actionName: string, context: Record<string, unknown>) => void;
}

/**
 * High-density accessible Workfront Work List table implementing:
 * - Proper <caption id>, <th scope="col">, button inside sortable th,
 *   aria-sort on active column only (never aria-sort="none")
 * - Single visually-hidden role="status" live region for sort announcements
 * - Container query responsive stacked layout + sticky column/row headers
 * - Native <dialog> row inspector with showModal() and explicit close control
 */
export const WorkfrontWorkList: React.FC<Props> = ({
  title,
  caption,
  items,
  initialFilter = '',
  showEntityType = true,
  allowedLinkOrigins,
}) => {
  const captionId = useId();
  const filterId = useId();
  const conditionFilterId = useId();
  const tableId = useId();
  const dialogTitleId = useId();
  const dialogRef = useRef<HTMLDialogElement | null>(null);
  const pressedOutsideRef = useRef(false);

  const [query, setQuery] = useState(initialFilter);
  const [conditionFilter, setConditionFilter] = useState<string>('ALL');
  const [sortKey, setSortKey] = useState<SortKey>('plannedCompletionDate');
  const [sortDirection, setSortDirection] = useState<SortDirection>('ascending');
  const [statusMessage, setStatusMessage] = useState('');
  const [selectedItem, setSelectedItem] = useState<WorkListItem | null>(null);

  const filteredAndSorted = useMemo(() => {
    const q = query.trim().toLowerCase();
    const filtered = items.filter((item) => {
      if (conditionFilter !== 'ALL' && item.condition !== conditionFilter) {
        return false;
      }
      if (!q) return true;
      return (
        item.name.toLowerCase().includes(q) ||
        item.refNumber.toLowerCase().includes(q) ||
        item.assignee.toLowerCase().includes(q) ||
        (item.projectName?.toLowerCase().includes(q) ?? false) ||
        item.status.label.toLowerCase().includes(q)
      );
    });

    const factor = sortDirection === 'ascending' ? 1 : -1;
    return [...filtered].sort((a, b) => {
      switch (sortKey) {
        case 'condition':
          return factor * (CONDITION_RANK[a.condition] - CONDITION_RANK[b.condition]);
        case 'priority':
          return factor * (PRIORITY_RANK[a.priority] - PRIORITY_RANK[b.priority]);
        case 'varianceDays':
          return factor * ((a.varianceDays ?? 0) - (b.varianceDays ?? 0));
        case 'plannedCompletionDate': {
          const da = Date.parse(a.plannedCompletionDate) || 0;
          const db = Date.parse(b.plannedCompletionDate) || 0;
          return factor * (da - db);
        }
        case 'status':
          return factor * collator.compare(a.status.label, b.status.label);
        case 'refNumber':
          return factor * collator.compare(a.refNumber, b.refNumber);
        case 'assignee':
          return factor * collator.compare(a.assignee, b.assignee);
        case 'name':
        default:
          return factor * collator.compare(a.name, b.name);
      }
    });
  }, [items, query, conditionFilter, sortKey, sortDirection]);

  const handleSort = (key: SortKey, columnLabel: string) => {
    const nextDirection: SortDirection =
      sortKey === key && sortDirection === 'ascending' ? 'descending' : 'ascending';
    setSortKey(key);
    setSortDirection(nextDirection);
    setStatusMessage(
      `Sorted by ${columnLabel}, ${nextDirection}, ${filteredAndSorted.length} rows`,
    );
  };

  const openInspector = (item: WorkListItem) => {
    setSelectedItem(item);
    const dialog = dialogRef.current;
    if (dialog && typeof dialog.showModal === 'function') {
      if (!dialog.open) dialog.showModal();
    }
  };

  const closeInspector = () => {
    const dialog = dialogRef.current;
    if (dialog && dialog.open && typeof dialog.close === 'function') {
      dialog.close();
    }
    setSelectedItem(null);
  };

  const renderSortHeader = (key: SortKey, label: string, className?: string) => {
    const isSorted = sortKey === key;
    return (
      <th
        scope="col"
        className={`wf-th-sortable ${className ?? ''}`}
        aria-sort={isSorted ? sortDirection : undefined}
      >
        <button
          type="button"
          className="wf-sort-btn"
          aria-description="Sortable"
          onClick={() => handleSort(key, label)}
        >
          <span>{label}</span>
          <SortIcon size={12} className="wf-sort-icon" />
        </button>
      </th>
    );
  };

  const selectedSafeUrl = selectedItem
    ? sanitizeAllowedLinkUrl(selectedItem.workfrontUrl, allowedLinkOrigins)
    : null;

  return (
    <section className="wf-card wf-worklist">
      <div className="wf-worklist__toolbar">
        <div>
          <h3 className="wf-card__title">{title}</h3>
          <p className="wf-meta-caption">
            Showing {filteredAndSorted.length} of {items.length} items
          </p>
        </div>

        <div role="search" className="wf-worklist__filters" aria-label={`Filter ${title}`}>
          <div className="wf-field-inline">
            <label htmlFor={filterId} className="visually-hidden">
              Search work items
            </label>
            <input
              id={filterId}
              type="search"
              className="wf-input"
              placeholder="Filter name, ref #, owner..."
              value={query}
              onChange={(e) => setQuery(e.target.value)}
            />
          </div>
          <div className="wf-field-inline">
            <label htmlFor={conditionFilterId} className="visually-hidden">
              Filter by condition
            </label>
            <select
              id={conditionFilterId}
              className="wf-select"
              value={conditionFilter}
              onChange={(e) => setConditionFilter(e.target.value)}
            >
              <option value="ALL">All Conditions</option>
              <option value="IN_TROUBLE">In Trouble</option>
              <option value="UNKNOWN">Unknown</option>
              <option value="AT_RISK">At Risk</option>
              <option value="ON_TARGET">On Target</option>
            </select>
          </div>
        </div>
      </div>

      {/* Single visually-hidden live region for sort announcements */}
      <div role="status" aria-live="polite" className="visually-hidden">
        {statusMessage}
      </div>

      <div
        role="region"
        aria-labelledby={captionId}
        tabIndex={0}
        className="wf-table-wrapper"
      >
        <table id={tableId} className="wf-table">
          <caption id={captionId} className="visually-hidden">
            {caption ?? title}
          </caption>
          <thead>
            <tr>
              {renderSortHeader('refNumber', 'Ref #', 'wf-col-ref')}
              {renderSortHeader('name', 'Work Item', 'wf-col-name')}
              {renderSortHeader('condition', 'Condition', 'wf-col-cond')}
              {renderSortHeader('status', 'Status', 'wf-col-status')}
              {renderSortHeader('priority', 'Priority', 'wf-col-priority')}
              {renderSortHeader('plannedCompletionDate', 'Due Date', 'wf-col-date')}
              {renderSortHeader('varianceDays', 'Variance', 'wf-col-var')}
              {renderSortHeader('assignee', 'Assignee', 'wf-col-owner')}
              <th scope="col" className="wf-col-action">
                Inspect
              </th>
            </tr>
          </thead>
          <tbody>
            {filteredAndSorted.length === 0 ? (
              <tr>
                <td colSpan={9} className="wf-table-empty">
                  No work items match the current filter.
                </td>
              </tr>
            ) : (
              filteredAndSorted.map((item) => {
                const variance = item.varianceDays ?? 0;
                const varianceClass =
                  variance > 0
                    ? 'wf-variance-badge--negative'
                    : variance < 0
                      ? 'wf-variance-badge--positive'
                      : 'wf-variance-badge--neutral';

                return (
                  <tr key={item.id} data-row-id={item.id}>
                    <td data-label="Ref #" className="wf-mono wf-cell-ellipsis">
                      {item.refNumber}
                    </td>
                    <th scope="row" className="wf-row-header">
                      <div className="wf-cell-name">
                        <span className="wf-truncate" title={undefined}>
                          {item.name}
                        </span>
                        <span className="wf-row-meta">
                          {showEntityType && (
                            <span className="wf-entity-tag">{item.entityType}</span>
                          )}
                          {item.projectName && (
                            <span className="wf-truncate">{item.projectName}</span>
                          )}
                          {item.tainted && (
                            <span className="wf-taint-chip">Untrusted comment</span>
                          )}
                        </span>
                      </div>
                    </th>
                    <td data-label="Condition">
                      <ConditionLight condition={item.condition} compact />
                    </td>
                    <td data-label="Status">
                      <StatusBadge {...item.status} />
                    </td>
                    <td data-label="Priority">
                      <span className={`wf-priority wf-priority--${item.priority.toLowerCase()}`}>
                        {item.priority}
                      </span>
                    </td>
                    <td data-label="Due Date" className="wf-nowrap">
                      <time dateTime={item.plannedCompletionDate}>
                        {formatShortDate(item.plannedCompletionDate)}
                      </time>
                    </td>
                    <td data-label="Variance" className="wf-nowrap">
                      <span className={`wf-variance-badge ${varianceClass}`}>
                        {variance > 0 ? `+${variance}d` : variance < 0 ? `${variance}d` : '0d'}
                      </span>
                    </td>
                    <td data-label="Assignee" className="wf-truncate">
                      {item.assignee}
                    </td>
                    <td data-label="Inspect">
                      <button
                        type="button"
                        className="wf-btn wf-btn--ghost wf-btn--sm"
                        onClick={() => openInspector(item)}
                        aria-label={`Details for ${item.name}`}
                      >
                        Details
                      </button>
                    </td>
                  </tr>
                );
              })
            )}
          </tbody>
        </table>
      </div>

      {/* Native modal <dialog> for accessible row inspection */}
      <dialog
        ref={dialogRef}
        className="wf-dialog"
        aria-labelledby={dialogTitleId}
        onCancel={closeInspector}
        onClose={() => setSelectedItem(null)}
        onPointerDown={(e) => {
          if ('closedBy' in HTMLDialogElement.prototype) return;
          const r = e.currentTarget.getBoundingClientRect();
          pressedOutsideRef.current =
            e.clientX < r.left || e.clientX > r.right || e.clientY < r.top || e.clientY > r.bottom;
        }}
        onPointerUp={(e) => {
          if ('closedBy' in HTMLDialogElement.prototype) return;
          const r = e.currentTarget.getBoundingClientRect();
          const outside =
            e.clientX < r.left || e.clientX > r.right || e.clientY < r.top || e.clientY > r.bottom;
          if (pressedOutsideRef.current && outside) {
            closeInspector();
          }
          pressedOutsideRef.current = false;
        }}
        {...({ closedby: 'any' } as Record<string, string>)}
      >
        {selectedItem && (
          <div className="wf-dialog__body">
            <div className="wf-dialog__header">
              <div>
                <p className="wf-meta-caption wf-mono">
                  {selectedItem.entityType.toUpperCase()} · Ref #{selectedItem.refNumber}
                </p>
                <h2 id={dialogTitleId} className="wf-dialog__title">
                  {selectedItem.name}
                </h2>
              </div>
              <button
                type="button"
                className="wf-icon-btn"
                aria-label="Close details dialog"
                onClick={closeInspector}
              >
                <CloseIcon size={16} />
              </button>
            </div>

            <div className="wf-dialog__badges">
              <ConditionLight condition={selectedItem.condition} />
              <StatusBadge {...selectedItem.status} />
              <span className={`wf-priority wf-priority--${selectedItem.priority.toLowerCase()}`}>
                {selectedItem.priority}
              </span>
            </div>

            <dl className="wf-meta-grid">
              <div>
                <dt>Assignee</dt>
                <dd>{selectedItem.assignee}</dd>
              </div>
              <div>
                <dt>Project</dt>
                <dd>{selectedItem.projectName ?? '—'}</dd>
              </div>
              <div>
                <dt>Planned Due</dt>
                <dd>{formatShortDate(selectedItem.plannedCompletionDate)}</dd>
              </div>
              <div>
                <dt>Projected Due</dt>
                <dd>{formatShortDate(selectedItem.projectedCompletionDate)}</dd>
              </div>
              <div>
                <dt>% Complete</dt>
                <dd>{selectedItem.percentComplete ?? 0}%</dd>
              </div>
              <div>
                <dt>Hours (Act / Plan)</dt>
                <dd>
                  {selectedItem.actualHours ?? '—'} / {selectedItem.plannedHours ?? '—'} h
                </dd>
              </div>
            </dl>

            {selectedItem.description && (
              <div className="wf-note-box">
                <strong>Details:</strong> {selectedItem.description}
              </div>
            )}

            <div className="wf-dialog__footer">
              {selectedSafeUrl && (
                <a
                  href={selectedSafeUrl}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="wf-btn wf-btn--secondary"
                >
                  Open in Workfront
                  <ExternalLinkIcon size={12} />
                </a>
              )}
              <button
                type="button"
                className="wf-btn wf-btn--primary"
                onClick={closeInspector}
              >
                Close
              </button>
            </div>
          </div>
        )}
      </dialog>
    </section>
  );
};
