import React from 'react';
import type { SessionState, ThreadSummary } from '../lib/types';
import { FolderIcon, LockIcon, PlusIcon, ShieldIcon, WarningIcon } from '../a2ui/icons';

interface ThreadSidebarProps {
  session: SessionState;
  threads: ThreadSummary[];
  activeThreadId: string | null;
  onSelectThread: (threadId: string) => void;
  onNewThread: () => void | Promise<void>;
  onPickWorkspace: () => void | Promise<void>;
  onSignOut: () => void | Promise<void>;
}

/**
 * Locked sidebar: Threads + Explicit Workspace Picker + Sign Out ONLY.
 * Strictly zero settings, skill editor, prompt editor, or endpoint config UI.
 */
export const ThreadSidebar: React.FC<ThreadSidebarProps> = ({
  session,
  threads,
  activeThreadId,
  onSelectThread,
  onNewThread,
  onPickWorkspace,
  onSignOut,
}) => {
  return (
    <aside className="pp-sidebar" aria-label="Workspace and threads">
      <div className="pp-sidebar__brand">
        <div className="pp-brand-mark pp-brand-mark--sm" aria-hidden="true">
          <ShieldIcon size={16} />
        </div>
        <div className="pp-sidebar__brand-text">
          <span className="pp-sidebar__name">PanoPockets</span>
          <span className="wf-meta-caption">
            {session.bundleVersion !== null ? `Bundle v${session.bundleVersion}` : 'Locked UI'}
          </span>
        </div>
      </div>

      <button
        type="button"
        className="wf-btn wf-btn--primary pp-sidebar__new-btn"
        onClick={() => void onNewThread()}
      >
        <PlusIcon size={14} />
        New Thread
      </button>

      <nav className="pp-sidebar__threads" aria-label="Conversation threads">
        <h2 className="pp-sidebar__section-title">Threads</h2>
        <ul className="pp-thread-list">
          {threads.map((thread) => {
            const isActive = thread.threadId === activeThreadId;
            return (
              <li key={thread.threadId}>
                <button
                  type="button"
                  className={`pp-thread-item ${isActive ? 'pp-thread-item--active' : ''}`}
                  aria-current={isActive ? 'true' : undefined}
                  onClick={() => onSelectThread(thread.threadId)}
                >
                  <span className="pp-thread-item__title wf-truncate">{thread.title}</span>
                  <span className="pp-thread-item__meta">
                    {thread.hasTaint && (
                      <span className="wf-taint-chip" aria-label="Contains untrusted input">
                        <WarningIcon size={11} />
                        Tainted
                      </span>
                    )}
                    {thread.activeEscalationRunId && (
                      <span className="wf-pill wf-pill--accent">Escalating</span>
                    )}
                    {thread.unreadCount > 0 && (
                      <span className="pp-unread-badge">{thread.unreadCount}</span>
                    )}
                  </span>
                </button>
              </li>
            );
          })}
        </ul>
      </nav>

      <section className="pp-workspace-box" aria-label="Authorized local workspace">
        <div className="pp-workspace-box__head">
          <FolderIcon size={14} />
          <span>Local Workspace</span>
          <span className="wf-entity-tag">Read-only</span>
        </div>

        {session.activeWorkspace ? (
          <div className="pp-workspace-box__current">
            <span className="wf-truncate wf-mono pp-workspace-path">
              {session.activeWorkspace.path}
            </span>
            {session.activeWorkspace.fileCount !== null && (
              <span className="wf-meta-caption">
                {session.activeWorkspace.fileCount} files indexed
              </span>
            )}
          </div>
        ) : (
          <p className="wf-meta-caption">
            No workspace selected. Ambient home folders are never mounted.
          </p>
        )}

        <button
          type="button"
          className="wf-btn wf-btn--secondary wf-btn--sm pp-workspace-box__btn"
          onClick={() => void onPickWorkspace()}
        >
          <FolderIcon size={13} />
          {session.activeWorkspace ? 'Change Workspace' : 'Choose Workspace Folder'}
        </button>
      </section>

      <footer className="pp-sidebar__footer">
        <div className="pp-sidebar__user">
          <strong className="wf-truncate">{session.displayName ?? 'Authenticated User'}</strong>
          <span className="wf-meta-caption wf-truncate">{session.email ?? ''}</span>
        </div>
        <button
          type="button"
          className="wf-btn wf-btn--ghost wf-btn--sm pp-sidebar__signout"
          onClick={() => void onSignOut()}
        >
          <LockIcon size={13} />
          Lock &amp; Sign Out
        </button>
      </footer>
    </aside>
  );
};
