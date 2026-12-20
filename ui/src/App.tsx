import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import type {
  ActionApprovalDecision,
  AttachmentRef,
  ChatMessage,
  DaemonSSEEvent,
  EscalationConsentDecision,
  EscalationStreamEvent,
  FreshnessState,
  ProactiveAlert,
  SessionState,
  ThreadSummary,
} from './lib/types';
import {
  createDaemonClient,
  getInMemoryIpcToken,
  type DaemonClient,
} from './lib/ipc';
import {
  DEMO_BOOTSTRAP,
  DEMO_MESSAGES_BY_THREAD,
  UNAUTHENTICATED_SESSION,
} from './lib/demoFixtures';
import { WorkfrontSurfaceRenderer } from './a2ui';
import { SignInGate } from './components/SignInGate';
import { FreshnessStrip } from './components/FreshnessStrip';
import { AlertsDrawer } from './components/AlertsDrawer';
import { ThreadSidebar } from './components/ThreadSidebar';
import { ChatComposer } from './components/ChatComposer';
import { PaperclipIcon, WarningIcon } from './a2ui/icons';
import { formatTimestamp } from './a2ui/security';
import { freshnessFromWire } from './lib/daemonWire';
import {
  applyCardDecisionToThreads,
  applyEscalationStreamEvent,
  markEscalationCancelled,
  mergeThreadMessages,
  upsertEscalationRunStarted,
} from './lib/escalationState';

const INITIAL_FRESHNESS: FreshnessState = {
  lastVerifiedSync: null,
  upstreamFreshness: null,
  syncTier: 'OFFLINE',
  health: 'offline_ro',
  nextPollInSeconds: null,
  activeRecordCount: null,
  lastTombstoneAt: null,
  warning: null,
};

const ALLOW_SANDBOX_PREVIEW =
  import.meta.env.DEV || import.meta.env.VITE_SANDBOX_PREVIEW === 'true';

export interface AppProps {
  client?: DaemonClient;
}

export const App: React.FC<AppProps> = (props) => {
  // Unmount the whole session on logout/lock, including drafts and pending
  // requests. Late responses can only update the discarded component.
  const [epoch, setEpoch] = useState(0);
  const reset = useCallback(() => setEpoch(n => n + 1), []);
  return <SessionApp key={epoch} {...props} reset={reset} autoConnect={epoch === 0} />;
};

const SessionApp: React.FC<AppProps & { reset: () => void; autoConnect: boolean }> =
({ client: injectedClient, reset, autoConnect }) => {
  const client = useMemo(
    () =>
      injectedClient ??
      createDaemonClient({
        getToken: getInMemoryIpcToken,
        onUnauthorized: reset,
      }),
    [injectedClient, reset],
  );

  const [session, setSession] = useState<SessionState>(UNAUTHENTICATED_SESSION);
  const [freshness, setFreshness] = useState<FreshnessState>(INITIAL_FRESHNESS);
  const [threads, setThreads] = useState<ThreadSummary[]>([]);
  const [activeThreadId, setActiveThreadId] = useState<string | null>(null);
  const [messagesByThread, setMessagesByThread] = useState<Record<string, ChatMessage[]>>({});
  const [alerts, setAlerts] = useState<ProactiveAlert[]>([]);
  const [pendingAttachments, setPendingAttachments] = useState<AttachmentRef[]>([]);

  const [alertsOpen, setAlertsOpen] = useState(false);
  const [connectionError, setConnectionError] = useState<string | null>(null);
  const [statusBanner, setStatusBanner] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [uploading, setUploading] = useState(false);
  const [refreshing, setRefreshing] = useState(false);
  const [sandboxMode, setSandboxMode] = useState(false);
  const [sseState, setSseState] = useState<'connecting' | 'open' | 'reconnecting' | 'closed'>('closed');

  const sessionGenRef = useRef(session.sessionGeneration);
  sessionGenRef.current = session.sessionGeneration;
  const activeThreadIdRef = useRef(activeThreadId);
  activeThreadIdRef.current = activeThreadId;
  const decidedActionsRef = useRef(new Map<string, 'approved' | 'rejected'>());
  const decidedEscalationsRef = useRef(new Map<string, 'approved' | 'rejected'>());
  const knownAttachmentsRef = useRef(new Map<string, AttachmentRef>());

  const loadThreadMessages = useCallback(
    async (threadId: string) => {
      if (sandboxMode) {
        return;
      }
      try {
        const res = await client.getThreadMessages(threadId);
        setMessagesByThread((prev) => ({
          ...prev,
          [threadId]: mergeThreadMessages(
            res.messages,
            prev[threadId],
            decidedActionsRef.current,
            decidedEscalationsRef.current,
            knownAttachmentsRef.current,
          ),
        }));
      } catch (err) {
        setStatusBanner(err instanceof Error ? err.message : 'Unable to load thread messages.');
      }
    },
    [client, sandboxMode],
  );

  const bootstrapFromDaemon = useCallback(async (expectedGeneration?: number) => {
    setBusy(true);
    setConnectionError(null);
    try {
      const snap = await client.getBootstrap(expectedGeneration);
      setSandboxMode(false);
      setSession(snap.session);
      setFreshness(snap.freshness);
      setThreads(snap.threads);
      setAlerts(snap.alerts);
      const firstThreadId = snap.threads[0]?.threadId ?? null;
      setActiveThreadId(firstThreadId);
      if (firstThreadId) {
        await loadThreadMessages(firstThreadId);
      }
    } catch (err) {
      const message =
        err instanceof Error ? err.message : 'Local PanoPockets daemon is unreachable.';
      setConnectionError(message);
    } finally {
      setBusy(false);
    }
  }, [client, loadThreadMessages]);

  useEffect(() => {
    if (autoConnect && !sandboxMode && (getInMemoryIpcToken() || injectedClient || import.meta.env.PANO_SANDBOX_BRIDGE)) {
      void bootstrapFromDaemon();
    }
  }, [autoConnect, bootstrapFromDaemon, injectedClient, sandboxMode]);

  const handleSSEEvent = useCallback((event: DaemonSSEEvent) => {
    switch (event.type) {
      case 'session.updated':
        if ((event.data as { state?: string }).state !== 'online') reset();
        break;
      case 'freshness.updated':
        setFreshness(event.data as FreshnessState);
        break;
      case 'alert.created': {
        const incoming = event.data as ProactiveAlert;
        setAlerts((prev) => [incoming, ...prev.filter((a) => a.alertId !== incoming.alertId)]);
        break;
      }
      case 'alert.acknowledged': {
        const ack = event.data as { alertId: string };
        setAlerts((prev) =>
          prev.map((a) => (a.alertId === ack.alertId ? { ...a, acknowledged: true } : a)),
        );
        break;
      }
      case 'message.created': {
        const rawMsg = event.data as ChatMessage;
        const msg: ChatMessage =
          rawMsg.attachments.length > 0 && knownAttachmentsRef.current.size > 0
            ? {
                ...rawMsg,
                attachments: rawMsg.attachments.map(
                  (att) => knownAttachmentsRef.current.get(att.attachmentId) ?? att,
                ),
              }
            : rawMsg;
        setMessagesByThread((prev) => {
          const list = prev[msg.threadId] ?? [];
          if (list.some((m) => m.messageId === msg.messageId)) return prev;
          return { ...prev, [msg.threadId]: [...list, msg] };
        });
        if (msg.tainted) {
          setThreads((prev) =>
            prev.map((t) =>
              t.threadId === msg.threadId ? { ...t, hasTaint: true, updatedAt: msg.createdAt } : t,
            ),
          );
        }
        break;
      }
      case 'message.delta': {
        const delta = event.data as { threadId: string; messageId: string; textDelta: string };
        setMessagesByThread((prev) => {
          const list = prev[delta.threadId] ?? [];
          return {
            ...prev,
            [delta.threadId]: list.map((m) =>
              m.messageId === delta.messageId ? { ...m, text: `${m.text}${delta.textDelta}` } : m,
            ),
          };
        });
        break;
      }
      case 'surface.updated': {
        const payload = event.data as {
          threadId: string;
          messageId: string;
          surface: ChatMessage['a2uiSurface'];
        };
        setMessagesByThread((prev) => {
          const list = prev[payload.threadId] ?? [];
          return {
            ...prev,
            [payload.threadId]: list.map((m) =>
              m.messageId === payload.messageId ? { ...m, a2uiSurface: payload.surface } : m,
            ),
          };
        });
        break;
      }
      case 'escalation.progress':
      case 'escalation.completed': {
        const escEvt = event.data as EscalationStreamEvent;
        if (!escEvt || typeof escEvt.runId !== 'string') break;
        const fallbackTid = activeThreadIdRef.current;
        let resolvedTid: string | null = escEvt.localThreadId ?? fallbackTid;
        const isTerminal =
          event.type === 'escalation.completed' ||
          ['run_completed', 'completed', 'done', 'run_cancelled', 'run_failed'].includes(
            escEvt.eventType,
          );
        setMessagesByThread((prev) => {
          const applied = applyEscalationStreamEvent(prev, escEvt, fallbackTid);
          resolvedTid = applied.resolvedThreadId ?? resolvedTid;
          return applied.messagesByThread;
        });
        if (resolvedTid) {
          const tid = resolvedTid;
          setThreads((prev) =>
            prev.map((t) =>
              t.threadId === tid
                ? { ...t, activeEscalationRunId: isTerminal ? null : escEvt.runId }
                : t,
            ),
          );
        }
        if (isTerminal) {
          setStatusBanner(
            escEvt.eventType === 'run_cancelled'
              ? `Remote Main DeepAgent run ${escEvt.runId} cancelled.`
              : escEvt.eventType === 'run_failed'
                ? `Remote Main DeepAgent run ${escEvt.runId} failed.`
                : `Remote Main DeepAgent run ${escEvt.runId} completed.`,
          );
        }
        break;
      }
      case 'bundle.degraded': {
        const degraded = event.data as { reason?: string } | null;
        setSession((prev) => ({ ...prev, offlineReadOnly: true }));
        setStatusBanner(
          degraded?.reason
            ? `Control Plane degraded to Offline Read-Only Mode: ${degraded.reason}`
            : 'Control Plane lease expired — degraded to Offline Read-Only Mode until a signed bundle timestamp is verified.',
        );
        break;
      }
      case 'auth.reauth_required':
        setStatusBanner(
          'One or more corporate identity bindings require re-authentication.',
        );
        break;
      default:
        break;
    }
  }, [reset]);

  useEffect(() => {
    if (!session.authenticated || sandboxMode) {
      return;
    }
    let disposed = false;
    async function verifySession() {
      try {
        const status = await client.getStatus();
        if (disposed) return;
        if (!status.session.authenticated || status.session_generation !== sessionGenRef.current) {
          reset();
          return;
        }
        setFreshness(freshnessFromWire(status.sync));
        setSession(prev => ({ ...prev, offlineReadOnly: status.read_only_offline,
          allowedLinkOrigins: status.allowed_link_origins }));
      } catch {
        if (!disposed) reset();
      }
    }
    const sub = client.subscribeEvents({
      onEvent: handleSSEEvent,
      onStateChange: state => {
        setSseState(state);
        if (!disposed && (state === 'reconnecting' || state === 'open')) void verifySession();
      },
      getCurrentGeneration: () => sessionGenRef.current,
    });
    const timer = window.setInterval(verifySession, 30_000);
    return () => {
      disposed = true;
      window.clearInterval(timer);
      sub.close();
    };
  }, [client, session.authenticated, sandboxMode, handleSSEEvent, reset]);

  const enterSandboxPreview = () => {
    setSandboxMode(true);
    setConnectionError(null);
    setStatusBanner('Loaded 100% synthetic preview data (no live daemon connected).');
    setSession(DEMO_BOOTSTRAP.session);
    setFreshness(DEMO_BOOTSTRAP.freshness);
    setThreads(DEMO_BOOTSTRAP.threads);
    setAlerts(DEMO_BOOTSTRAP.alerts);
    setMessagesByThread(DEMO_MESSAGES_BY_THREAD);
    setActiveThreadId(DEMO_BOOTSTRAP.threads[0]?.threadId ?? null);
  };

  const handleSignIn = async () => {
    setBusy(true);
    setConnectionError(null);
    try {
      const login = await client.signIn();
      await bootstrapFromDaemon(login.session_generation);
    } catch (err) {
      setConnectionError(err instanceof Error ? err.message : 'Sign-in request failed.');
    } finally {
      setBusy(false);
    }
  };

  const handleSignOut = async () => {
    if (!sandboxMode) {
      try {
        await client.signOut();
      } catch {
        // Proceed with local lock wipe regardless.
      }
    }
    reset();
  };

  const handleSelectThread = (threadId: string) => {
    setActiveThreadId(threadId);
    setPendingAttachments([]);
    setThreads((prev) =>
      prev.map((t) => (t.threadId === threadId ? { ...t, unreadCount: 0 } : t)),
    );
    if (!messagesByThread[threadId]) {
      void loadThreadMessages(threadId);
    }
  };

  const handleNewThread = async () => {
    setPendingAttachments([]);
    if (sandboxMode) {
      const newId = `thr-local-${Date.now()}`;
      const newThread: ThreadSummary = {
        threadId: newId,
        title: 'New Conversation',
        updatedAt: new Date().toISOString(),
        unreadCount: 0,
        hasTaint: false,
        activeEscalationRunId: null,
      };
      setThreads((prev) => [newThread, ...prev]);
      setMessagesByThread((prev) => ({ ...prev, [newId]: [] }));
      setActiveThreadId(newId);
      return;
    }
    try {
      const res = await client.createThread('New Conversation');
      setThreads((prev) => [res.thread, ...prev]);
      setMessagesByThread((prev) => ({ ...prev, [res.thread.threadId]: [] }));
      setActiveThreadId(res.thread.threadId);
    } catch (err) {
      setStatusBanner(err instanceof Error ? err.message : 'Could not create thread.');
    }
  };

  const handlePickWorkspace = async () => {
    if (sandboxMode) {
      setStatusBanner('Workspace picker in preview mode keeps ~/PanoPockets Workspace (read-only).');
      return;
    }
    try {
      const res = await client.pickWorkspace();
      setSession((prev) => ({ ...prev, activeWorkspace: res.workspace }));
      setStatusBanner(`Workspace updated: ${res.workspace.label} (read-only)`);
    } catch (err) {
      setStatusBanner(err instanceof Error ? err.message : 'Workspace selection cancelled or failed.');
    }
  };

  const ensureActiveThread = async (initialTitle?: string): Promise<string | null> => {
    if (activeThreadIdRef.current) {
      return activeThreadIdRef.current;
    }
    const title = initialTitle?.trim().slice(0, 48) || 'New Conversation';
    if (sandboxMode) {
      const newId = `thr-local-${Date.now()}`;
      const newThread: ThreadSummary = {
        threadId: newId,
        title,
        updatedAt: new Date().toISOString(),
        unreadCount: 0,
        hasTaint: false,
        activeEscalationRunId: null,
      };
      setThreads((prev) => [newThread, ...prev]);
      setMessagesByThread((prev) => ({ ...prev, [newId]: [] }));
      setActiveThreadId(newId);
      activeThreadIdRef.current = newId;
      return newId;
    }
    const res = await client.createThread(title);
    setThreads((prev) => [res.thread, ...prev]);
    setMessagesByThread((prev) => ({ ...prev, [res.thread.threadId]: [] }));
    setActiveThreadId(res.thread.threadId);
    activeThreadIdRef.current = res.thread.threadId;
    return res.thread.threadId;
  };

  const handleAttachFiles = async (files: File[]) => {
    let targetThreadId: string | null = activeThreadIdRef.current;
    if (!targetThreadId) {
      try {
        targetThreadId = await ensureActiveThread('New Conversation');
      } catch (err) {
        setStatusBanner(err instanceof Error ? err.message : 'Could not create thread.');
        return;
      }
    }
    if (!targetThreadId) return;
    if (sandboxMode) {
      const syntheticRefs: AttachmentRef[] = files.map((file, idx) => ({
        attachmentId: `att-${Date.now()}-${idx}`,
        name: file.name,
        sizeBytes: file.size,
        mimeType: file.type || 'application/octet-stream',
        source: 'LOCAL_FILE',
        trusted: false,
      }));
      syntheticRefs.forEach((ref) => knownAttachmentsRef.current.set(ref.attachmentId, ref));
      setPendingAttachments((prev) => [...prev, ...syntheticRefs]);
      return;
    }
    setUploading(true);
    try {
      const uploaded = await Promise.all(
        files.map((file) => client.uploadAttachment(targetThreadId!, file)),
      );
      uploaded.forEach((ref) => knownAttachmentsRef.current.set(ref.attachmentId, ref));
      setPendingAttachments((prev) => [...prev, ...uploaded]);
    } catch (err) {
      setStatusBanner(err instanceof Error ? err.message : 'Failed to attach file.');
    } finally {
      setUploading(false);
    }
  };

  const handleSendMessage = async (text: string) => {
    let targetThreadId: string | null = activeThreadIdRef.current;
    if (!targetThreadId) {
      try {
        targetThreadId = await ensureActiveThread(text);
      } catch (err) {
        setStatusBanner(err instanceof Error ? err.message : 'Could not create thread.');
        return;
      }
    }
    if (!targetThreadId) return;
    const attachmentsToSend = [...pendingAttachments];
    setPendingAttachments([]);

    if (sandboxMode) {
      const newMsg: ChatMessage = {
        messageId: `msg-${Date.now()}`,
        threadId: targetThreadId,
        role: 'user',
        text,
        createdAt: new Date().toISOString(),
        tainted: attachmentsToSend.length > 0,
        sources: [],
        attachments: attachmentsToSend,
        a2uiSurface: null,
      };
      setMessagesByThread((prev) => ({
        ...prev,
        [targetThreadId!]: [...(prev[targetThreadId!] ?? []), newMsg],
      }));
      return;
    }

    try {
      await client.sendMessage({
        threadId: targetThreadId,
        text,
        attachmentIds: attachmentsToSend.map((a) => a.attachmentId),
      });
      // Also recover the user/assistant messages if the stream was reconnecting.
      await loadThreadMessages(targetThreadId);
    } catch (err) {
      setStatusBanner(err instanceof Error ? err.message : 'Failed to send message.');
    }
  };

  const handleRefreshSync = async () => {
    if (sandboxMode) {
      setFreshness((prev) => ({
        ...prev,
        lastVerifiedSync: new Date().toISOString(),
      }));
      return;
    }
    setRefreshing(true);
    try {
      await client.triggerSyncNow();
    } catch (err) {
      setStatusBanner(err instanceof Error ? err.message : 'Sync refresh failed.');
    } finally {
      setRefreshing(false);
    }
  };

  const handleAcknowledgeAlert = async (alertId: string) => {
    setAlerts((prev) =>
      prev.map((a) => (a.alertId === alertId ? { ...a, acknowledged: true } : a)),
    );
    if (!sandboxMode) {
      try {
        await client.acknowledgeAlert(alertId);
      } catch (err) {
        setStatusBanner(err instanceof Error ? err.message : 'Could not acknowledge alert.');
      }
    }
  };

  const handleActionDecision = async (decision: ActionApprovalDecision) => {
    const nextStatus = decision.decision === 'approve' ? 'approved' : 'rejected';
    if (sandboxMode) {
      decidedActionsRef.current.set(decision.intentId, nextStatus);
      setMessagesByThread((prev) =>
        applyCardDecisionToThreads(prev, 'action', decision.intentId, nextStatus),
      );
      setStatusBanner(
        `Preview mode: recorded ${decision.decision.toUpperCase()} for intent ${decision.intentId}.`,
      );
      return;
    }
    try {
      const res = await client.submitActionDecision(decision);
      decidedActionsRef.current.set(decision.intentId, nextStatus);
      setMessagesByThread((prev) =>
        applyCardDecisionToThreads(prev, 'action', decision.intentId, nextStatus),
      );
      const receiptDetail = res.receipt?.message ? ` — ${res.receipt.message}` : '';
      setStatusBanner(`Intent ${decision.intentId} ${nextStatus}${receiptDetail}.`);
    } catch (err) {
      setStatusBanner(err instanceof Error ? err.message : 'Action verification failed.');
    }
  };

  const handleEscalationConsent = async (decision: EscalationConsentDecision) => {
    const nextStatus = decision.decision === 'approve' ? 'approved' : 'rejected';
    if (sandboxMode) {
      decidedEscalationsRef.current.set(decision.envelopeId, nextStatus);
      setMessagesByThread((prev) =>
        applyCardDecisionToThreads(prev, 'escalation', decision.envelopeId, nextStatus),
      );
      setStatusBanner(
        `Preview mode: escalation consent ${decision.decision.toUpperCase()} for envelope ${decision.envelopeId}.`,
      );
      return;
    }
    try {
      const res = await client.submitEscalationConsent(decision);
      decidedEscalationsRef.current.set(decision.envelopeId, nextStatus);
      setMessagesByThread((prev) => {
        let next = applyCardDecisionToThreads(prev, 'escalation', decision.envelopeId, nextStatus);
        const targetThreadId = res.result.local_thread_id ?? activeThreadIdRef.current;
        if (decision.decision === 'approve' && res.result.run_id && targetThreadId) {
          next = upsertEscalationRunStarted(next, {
            localThreadId: targetThreadId,
            runId: res.result.run_id,
            remoteThreadId: res.result.thread_id,
            status: res.result.status,
          });
        }
        return next;
      });
      if (decision.decision === 'approve' && res.result.run_id) {
        const targetThreadId = res.result.local_thread_id ?? activeThreadIdRef.current;
        if (targetThreadId && res.result.status === 'running') {
          setThreads((prev) =>
            prev.map((t) =>
              t.threadId === targetThreadId
                ? { ...t, activeEscalationRunId: res.result.run_id ?? null }
                : t,
            ),
          );
        }
        setStatusBanner(
          `Escalation ${decision.envelopeId} approved — Remote Main DeepAgent run ${res.result.run_id} (${res.result.status}).`,
        );
      } else {
        setStatusBanner(`Escalation ${decision.envelopeId} ${nextStatus}.`);
      }
    } catch (err) {
      setStatusBanner(err instanceof Error ? err.message : 'Escalation consent failed.');
    }
  };

  const handleCancelEscalation = async (runId: string) => {
    if (sandboxMode) {
      setMessagesByThread((prev) => markEscalationCancelled(prev, runId));
      setStatusBanner(`Preview mode: requested cancellation for run ${runId}.`);
      return;
    }
    try {
      await client.cancelEscalation(runId);
      setMessagesByThread((prev) => markEscalationCancelled(prev, runId));
      setThreads((prev) =>
        prev.map((t) => (t.activeEscalationRunId === runId ? { ...t, activeEscalationRunId: null } : t)),
      );
      setStatusBanner(`Requested cancellation for escalation run ${runId}.`);
    } catch (err) {
      setStatusBanner(err instanceof Error ? err.message : 'Could not cancel escalation.');
    }
  };

  const unreadAlertCount = useMemo(
    () => alerts.filter((a) => !a.acknowledged).length,
    [alerts],
  );

  const activeThread = useMemo(
    () => threads.find((t) => t.threadId === activeThreadId) ?? null,
    [threads, activeThreadId],
  );

  const activeMessages = activeThreadId ? (messagesByThread[activeThreadId] ?? []) : [];

  useEffect(() => {
    document.title = session.authenticated && activeThread
      ? `${activeThread.title} | PanoPockets`
      : 'PanoPockets | Enterprise Personal Assistant';
  }, [session.authenticated, activeThread]);

  if (!session.authenticated) {
    return (
      <>
        <a href="#main-content" className="skip-link visually-hidden">
          Skip to sign-in
        </a>
        <SignInGate
          session={session}
          connectionError={connectionError}
          busy={busy}
          onSignIn={handleSignIn}
          onRetryConnection={bootstrapFromDaemon}
          allowSandboxPreview={ALLOW_SANDBOX_PREVIEW}
          onEnterSandboxPreview={enterSandboxPreview}
        />
      </>
    );
  }

  return (
    <div className="pp-shell">
      <a href="#main-content" className="skip-link visually-hidden">
        Skip to conversation canvas
      </a>

      <ThreadSidebar
        session={session}
        threads={threads}
        activeThreadId={activeThreadId}
        onSelectThread={handleSelectThread}
        onNewThread={handleNewThread}
        onPickWorkspace={handlePickWorkspace}
        onSignOut={handleSignOut}
      />

      <div className="pp-workspace-col">
        <FreshnessStrip
          freshness={freshness}
          offlineReadOnly={session.offlineReadOnly}
          sseState={sseState}
          unreadAlertCount={unreadAlertCount}
          refreshing={refreshing}
          onRefresh={handleRefreshSync}
          onOpenAlerts={() => setAlertsOpen(true)}
        />

        {statusBanner && (
          <div className="pp-status-banner" role="status" aria-live="polite">
            <span>{statusBanner}</span>
            <button
              type="button"
              className="wf-btn wf-btn--ghost wf-btn--sm"
              onClick={() => setStatusBanner(null)}
            >
              Dismiss
            </button>
          </div>
        )}

        <main id="main-content" className="pp-canvas">
          <div className="pp-canvas__header">
            <h1 className="pp-canvas__title">
              {activeThread?.title ?? 'New Conversation'}
            </h1>
            {activeThread?.hasTaint && (
              <span className="wf-taint-chip">
                <WarningIcon size={12} />
                Contains untrusted external input
              </span>
            )}
          </div>

          <div className="pp-messages">
            {activeMessages.length === 0 ? (
              <div className="wf-card pp-empty-state">
                <h2 className="wf-card__title">Ready to help</h2>
                <p className="wf-meta-caption">
                  Ask about your Workfront projects, overdue tasks, pending approvals, or Microsoft Work IQ context. Drop files below to attach them to a single turn.
                </p>
              </div>
            ) : (
              activeMessages.map((msg) => (
                <article
                  key={msg.messageId}
                  className={`pp-message pp-message--${msg.role}`}
                >
                  <header className="pp-message__head">
                    <span className="pp-message__role">
                      {msg.role === 'user'
                        ? session.displayName ?? 'You'
                        : msg.role === 'daemon'
                          ? 'Daemon (Trusted)'
                          : 'PanoPockets'}
                    </span>
                    <time dateTime={msg.createdAt} className="wf-meta-caption">
                      {formatTimestamp(msg.createdAt)}
                    </time>
                    {msg.tainted && (
                      <span className="wf-taint-chip">
                        <WarningIcon size={11} />
                        Tainted turn
                      </span>
                    )}
                  </header>

                  <p className="pp-message__text">{msg.text}</p>

                  {msg.sources.length > 0 && (
                    <ul className="pp-provenance-row" aria-label="Source provenance">
                      {msg.sources.map((src) => (
                        <li key={`${src.source}-${src.resourceId}`}>
                          <span className="wf-entity-tag">{src.source}</span>{' '}
                          <span className="wf-meta-caption">{src.label}</span>
                          {!src.trusted && <span className="wf-taint-chip">Untrusted</span>}
                        </li>
                      ))}
                    </ul>
                  )}

                  {msg.attachments.length > 0 && (
                    <ul className="pp-attachment-list" aria-label="Message attachments">
                      {msg.attachments.map((att) => (
                        <li key={att.attachmentId} className="pp-attachment-chip">
                          <PaperclipIcon size={12} />
                          <span>{att.name}</span>
                          <span className="wf-taint-chip">Untrusted</span>
                        </li>
                      ))}
                    </ul>
                  )}

                  {(msg.surfaces ?? (msg.a2uiSurface ? [msg.a2uiSurface] : [])).map((surface, index) => (
                    <div key={`${surface.surfaceId}-${index}`} className="pp-message__surface">
                      <WorkfrontSurfaceRenderer
                        envelope={surface}
                        allowedLinkOrigins={session.allowedLinkOrigins}
                        onAction={(dispatch) => {
                          setStatusBanner(
                            `Surface action "${dispatch.actionName}" (sendDataModel=${String(dispatch.sendDataModel)})`,
                          );
                        }}
                        onActionDecision={handleActionDecision}
                        onEscalationConsent={handleEscalationConsent}
                        onCancelEscalation={handleCancelEscalation}
                      />
                    </div>
                  ))}
                </article>
              ))
            )}
          </div>
        </main>

        <div className="pp-composer-dock">
          <ChatComposer
            disabled={!session.authenticated}
            offlineReadOnly={session.offlineReadOnly}
            attachments={pendingAttachments}
            uploading={uploading}
            onAttachFiles={handleAttachFiles}
            onRemoveAttachment={(id) =>
              setPendingAttachments((prev) => prev.filter((a) => a.attachmentId !== id))
            }
            onSend={handleSendMessage}
          />
        </div>
      </div>

      <AlertsDrawer
        open={alertsOpen}
        alerts={alerts}
        onClose={() => setAlertsOpen(false)}
        onAcknowledge={handleAcknowledgeAlert}
        onOpenThread={handleSelectThread}
      />
    </div>
  );
};

export default App;
