import { WORKFRONT_CATALOG_ID } from '../a2ui/catalog';
import type {
  A2UISurfaceEnvelope,
  A2UISurfaceNode,
  AttachmentRef,
  ChatMessage,
  EscalationStreamEvent,
} from './types';

type CardStatus = 'approved' | 'rejected';

const TERMINAL_TRACE_STATUSES = new Set(['completed', 'failed', 'cancelled']);

function updateNodeDecision(
  node: A2UISurfaceNode,
  kind: 'action' | 'escalation',
  targetId: string,
  nextStatus: CardStatus,
): A2UISurfaceNode {
  const isMatch =
    (kind === 'action' &&
      node.component === 'ActionApprovalCard' &&
      node.props.intentId === targetId) ||
    (kind === 'escalation' &&
      node.component === 'EscalationConsentCard' &&
      node.props.envelopeId === targetId);

  const nextProps = isMatch ? { ...node.props, status: nextStatus } : node.props;
  const nextChildren = node.children?.map((child) =>
    updateNodeDecision(child, kind, targetId, nextStatus),
  );

  if (nextProps === node.props && (!node.children || nextChildren?.every((c, i) => c === node.children?.[i]))) {
    return node;
  }
  return {
    ...node,
    props: nextProps,
    ...(nextChildren ? { children: nextChildren } : {}),
  };
}

function updateEnvelopeDecision(
  env: A2UISurfaceEnvelope,
  kind: 'action' | 'escalation',
  targetId: string,
  nextStatus: CardStatus,
): A2UISurfaceEnvelope {
  const nextRoot = updateNodeDecision(env.root, kind, targetId, nextStatus);
  return nextRoot === env.root ? env : { ...env, root: nextRoot };
}

export function applyCardDecisionToMessage(
  msg: ChatMessage,
  kind: 'action' | 'escalation',
  targetId: string,
  nextStatus: CardStatus,
): ChatMessage {
  const currentSurfaces = msg.surfaces ?? (msg.a2uiSurface ? [msg.a2uiSurface] : []);
  if (currentSurfaces.length === 0) return msg;
  const nextSurfaces = currentSurfaces.map((s) =>
    updateEnvelopeDecision(s, kind, targetId, nextStatus),
  );
  if (nextSurfaces.every((s, idx) => s === currentSurfaces[idx])) {
    return msg;
  }
  return {
    ...msg,
    surfaces: nextSurfaces,
    a2uiSurface: nextSurfaces[0] ?? null,
  };
}

export function applyCardDecisionToThreads(
  messagesByThread: Record<string, ChatMessage[]>,
  kind: 'action' | 'escalation',
  targetId: string,
  nextStatus: CardStatus,
): Record<string, ChatMessage[]> {
  let changed = false;
  const out: Record<string, ChatMessage[]> = {};
  for (const [tid, list] of Object.entries(messagesByThread)) {
    const nextList = list.map((msg) => {
      const updated = applyCardDecisionToMessage(msg, kind, targetId, nextStatus);
      if (updated !== msg) changed = true;
      return updated;
    });
    out[tid] = nextList;
  }
  return changed ? out : messagesByThread;
}

interface TraceStepItem {
  stepId: string;
  label: string;
  state: 'pending' | 'running' | 'completed' | 'failed' | 'cancelled';
  durationMs?: number;
  detail?: string;
}

interface TraceCitationItem {
  id: string;
  label: string;
  source: string;
  url?: string;
}

interface TracePropsState {
  runId: string;
  threadId?: string;
  status: 'queued' | 'running' | 'reconnecting' | 'completed' | 'failed' | 'cancelled';
  lastEventId?: string;
  startedAt: string;
  updatedAt?: string;
  steps: TraceStepItem[];
  citations: TraceCitationItem[];
  summary?: string;
  reconnectCount?: number;
}

function buildTraceMessage(
  localThreadId: string,
  trace: TracePropsState,
  createdAt: string,
  narrativeText: string,
): ChatMessage {
  const envelope: A2UISurfaceEnvelope = {
    surfaceId: `escalation-trace-${trace.runId}`,
    protocolVersion: '1.0',
    catalogId: WORKFRONT_CATALOG_ID,
    generatedBy: 'daemon',
    generatedAt: trace.updatedAt ?? createdAt,
    root: {
      id: `trace-root-${trace.runId}`,
      component: 'DeepAgentTraceCard',
      props: { ...trace },
    },
  };
  return {
    messageId: `msg-esc-${trace.runId}`,
    threadId: localThreadId,
    role: 'daemon',
    text: narrativeText,
    createdAt,
    tainted: false,
    sources: [
      {
        source: 'MAIN_DEEPAGENT',
        resourceId: trace.runId,
        label: 'Remote Main DeepAgent',
        trusted: true,
      },
    ],
    attachments: [],
    a2uiSurface: envelope,
    surfaces: [envelope],
  };
}

function extractTraceProps(msg: ChatMessage | undefined): TracePropsState | null {
  const env = msg?.surfaces?.[0] ?? msg?.a2uiSurface;
  if (!env || env.root.component !== 'DeepAgentTraceCard') return null;
  const p = env.root.props;
  return {
    runId: String(p.runId ?? ''),
    threadId: typeof p.threadId === 'string' ? p.threadId : undefined,
    status: (p.status as TracePropsState['status']) ?? 'running',
    lastEventId: typeof p.lastEventId === 'string' ? p.lastEventId : undefined,
    startedAt: String(p.startedAt ?? msg?.createdAt ?? new Date().toISOString()),
    updatedAt: typeof p.updatedAt === 'string' ? p.updatedAt : undefined,
    steps: Array.isArray(p.steps) ? [...(p.steps as TraceStepItem[])] : [],
    citations: Array.isArray(p.citations) ? [...(p.citations as TraceCitationItem[])] : [],
    summary: typeof p.summary === 'string' ? p.summary : undefined,
    reconnectCount: typeof p.reconnectCount === 'number' ? p.reconnectCount : 0,
  };
}

export function upsertEscalationRunStarted(
  messagesByThread: Record<string, ChatMessage[]>,
  params: {
    localThreadId: string;
    runId: string;
    remoteThreadId?: string;
    status?: string;
    nowIso?: string;
  },
): Record<string, ChatMessage[]> {
  const now = params.nowIso ?? new Date().toISOString();
  const list = messagesByThread[params.localThreadId] ?? [];
  const msgId = `msg-esc-${params.runId}`;
  const existingIdx = list.findIndex((m) => m.messageId === msgId);
  const existingMsg = existingIdx >= 0 ? list[existingIdx] : undefined;
  const existingTrace = extractTraceProps(existingMsg);

  const requestedStatus = (params.status ?? 'running').toLowerCase();
  const normalizedStatus: TracePropsState['status'] =
    requestedStatus === 'completed' || requestedStatus === 'failed' || requestedStatus === 'cancelled' || requestedStatus === 'queued'
      ? requestedStatus
      : 'running';

  const mergedTrace: TracePropsState = existingTrace
    ? {
        ...existingTrace,
        threadId: existingTrace.threadId ?? params.remoteThreadId,
        // Never downgrade a terminal state that arrived earlier via SSE.
        status: TERMINAL_TRACE_STATUSES.has(existingTrace.status)
          ? existingTrace.status
          : normalizedStatus,
      }
    : {
        runId: params.runId,
        threadId: params.remoteThreadId,
        status: normalizedStatus,
        startedAt: now,
        updatedAt: now,
        steps: [
          {
            stepId: `${params.runId}:init`,
            label: 'Consent verified; escalation dispatched to Remote Main DeepAgent',
            state: 'completed',
          },
        ],
        citations: [],
        reconnectCount: 0,
      };

  const narrative = existingMsg?.text || 'Remote Main DeepAgent escalation running under Main DeepAgent credentials.';
  const updatedMsg = buildTraceMessage(
    params.localThreadId,
    mergedTrace,
    existingMsg?.createdAt ?? now,
    narrative,
  );

  const nextList =
    existingIdx >= 0
      ? list.map((m, i) => (i === existingIdx ? updatedMsg : m))
      : [...list, updatedMsg];
  return { ...messagesByThread, [params.localThreadId]: nextList };
}

export function applyEscalationStreamEvent(
  messagesByThread: Record<string, ChatMessage[]>,
  evt: EscalationStreamEvent,
  fallbackThreadId: string | null,
): { messagesByThread: Record<string, ChatMessage[]>; resolvedThreadId: string | null; isTerminal: boolean } {
  const msgId = `msg-esc-${evt.runId}`;
  let targetThreadId = evt.localThreadId;
  if (!targetThreadId) {
    for (const [tid, list] of Object.entries(messagesByThread)) {
      if (list.some((m) => m.messageId === msgId)) {
        targetThreadId = tid;
        break;
      }
    }
  }
  if (!targetThreadId) {
    targetThreadId = fallbackThreadId;
  }
  if (!targetThreadId) {
    return { messagesByThread, resolvedThreadId: null, isTerminal: false };
  }

  const list = messagesByThread[targetThreadId] ?? [];
  const existingIdx = list.findIndex((m) => m.messageId === msgId);
  const existingMsg = existingIdx >= 0 ? list[existingIdx] : undefined;
  const trace: TracePropsState = extractTraceProps(existingMsg) ?? {
    runId: evt.runId,
    threadId: evt.remoteThreadId,
    status: 'running',
    startedAt: evt.timestamp,
    updatedAt: evt.timestamp,
    steps: [],
    citations: [],
    reconnectCount: 0,
  };

  trace.threadId = trace.threadId ?? evt.remoteThreadId;
  trace.lastEventId = evt.eventId;
  trace.updatedAt = evt.timestamp;

  const upsertStep = (step: TraceStepItem) => {
    const idx = trace.steps.findIndex((s) => s.stepId === step.stepId);
    if (idx >= 0) {
      trace.steps[idx] = step;
    } else if (trace.steps.length < 40) {
      trace.steps.push(step);
    }
  };

  let narrative = existingMsg?.text || 'Remote Main DeepAgent escalation running.';
  let isTerminal = false;

  switch (evt.eventType) {
    case 'run_started':
      if (!TERMINAL_TRACE_STATUSES.has(trace.status)) {
        trace.status = 'running';
      }
      upsertStep({
        stepId: evt.eventId,
        label: typeof evt.payload.goal_summary === 'string'
          ? `Run started: ${evt.payload.goal_summary.slice(0, 120)}`
          : 'Escalation run started',
        state: 'completed',
      });
      break;
    case 'subagent_step':
      upsertStep({
        stepId: evt.eventId,
        label: String(evt.payload.summary ?? evt.payload.step ?? 'Subagent step completed').slice(0, 160),
        state: evt.payload.status === 'failed' ? 'failed' : 'completed',
      });
      break;
    case 'evidence_cited': {
      const rawCits = Array.isArray(evt.payload.citations) ? evt.payload.citations : [];
      rawCits.forEach((cit, idx) => {
        const item: TraceCitationItem =
          typeof cit === 'string'
            ? { id: `${evt.eventId}-${idx}`, label: cit.slice(0, 160), source: 'MAIN_DEEPAGENT' }
            : typeof cit === 'object' && cit !== null
              ? {
                  id: String((cit as Record<string, unknown>).id ?? `${evt.eventId}-${idx}`),
                  label: String((cit as Record<string, unknown>).label ?? 'Source').slice(0, 160),
                  source: String((cit as Record<string, unknown>).source ?? 'MAIN_DEEPAGENT').slice(0, 64),
                  url: typeof (cit as Record<string, unknown>).url === 'string'
                    ? String((cit as Record<string, unknown>).url)
                    : undefined,
                }
              : { id: `${evt.eventId}-${idx}`, label: String(cit).slice(0, 160), source: 'MAIN_DEEPAGENT' };
        if (!trace.citations.some((c) => c.id === item.id || c.label === item.label) && trace.citations.length < 30) {
          trace.citations.push(item);
        }
      });
      break;
    }
    case 'answer_delta': {
      const deltaText = typeof evt.payload.text === 'string' ? evt.payload.text.trim() : '';
      if (deltaText) {
        if (!trace.summary) {
          trace.summary = deltaText.slice(0, 2000);
        } else if (!trace.summary.includes(deltaText)) {
          trace.summary = `${trace.summary}\n${deltaText}`.slice(0, 2000);
        }
        narrative = trace.summary;
      }
      break;
    }
    case 'run_completed':
    case 'completed':
    case 'done':
      trace.status = 'completed';
      isTerminal = true;
      upsertStep({
        stepId: evt.eventId,
        label: 'Remote Main DeepAgent run completed',
        state: 'completed',
      });
      if (!trace.summary) {
        narrative = 'Remote Main DeepAgent escalation completed.';
      }
      break;
    case 'run_cancelled':
      trace.status = 'cancelled';
      isTerminal = true;
      upsertStep({
        stepId: evt.eventId,
        label: 'Escalation run cancelled',
        state: 'cancelled',
      });
      narrative = 'Remote Main DeepAgent escalation was cancelled.';
      break;
    case 'run_failed':
      trace.status = 'failed';
      isTerminal = true;
      upsertStep({
        stepId: evt.eventId,
        label: String(evt.payload.error ?? 'Escalation run failed').slice(0, 160),
        state: 'failed',
      });
      narrative = 'Remote Main DeepAgent escalation failed.';
      break;
    default:
      upsertStep({
        stepId: evt.eventId,
        label: evt.eventType.replace(/_/g, ' '),
        state: 'running',
      });
      break;
  }

  const updatedMsg = buildTraceMessage(
    targetThreadId,
    trace,
    existingMsg?.createdAt ?? evt.timestamp,
    narrative,
  );
  const nextList =
    existingIdx >= 0
      ? list.map((m, i) => (i === existingIdx ? updatedMsg : m))
      : [...list, updatedMsg];
  return {
    messagesByThread: { ...messagesByThread, [targetThreadId]: nextList },
    resolvedThreadId: targetThreadId,
    isTerminal,
  };
}

export function markEscalationCancelled(
  messagesByThread: Record<string, ChatMessage[]>,
  runId: string,
): Record<string, ChatMessage[]> {
  const msgId = `msg-esc-${runId}`;
  let changed = false;
  const out: Record<string, ChatMessage[]> = {};
  for (const [tid, list] of Object.entries(messagesByThread)) {
    out[tid] = list.map((msg) => {
      if (msg.messageId !== msgId) return msg;
      const trace = extractTraceProps(msg);
      if (!trace || trace.status === 'cancelled' || trace.status === 'completed') return msg;
      changed = true;
      return buildTraceMessage(
        tid,
        { ...trace, status: 'cancelled', updatedAt: new Date().toISOString() },
        msg.createdAt,
        'Remote Main DeepAgent escalation was cancelled.',
      );
    });
  }
  return changed ? out : messagesByThread;
}

export function mergeThreadMessages(
  serverMessages: ChatMessage[],
  existingMessages: ChatMessage[] | undefined,
  decidedActions: ReadonlyMap<string, CardStatus>,
  decidedEscalations: ReadonlyMap<string, CardStatus>,
  knownAttachments: ReadonlyMap<string, AttachmentRef>,
): ChatMessage[] {
  const enriched = serverMessages.map((msg) => {
    let next = msg;
    if (msg.attachments.length > 0 && knownAttachments.size > 0) {
      next = {
        ...next,
        attachments: msg.attachments.map((att) => knownAttachments.get(att.attachmentId) ?? att),
      };
    }
    for (const [intentId, status] of decidedActions.entries()) {
      next = applyCardDecisionToMessage(next, 'action', intentId, status);
    }
    for (const [envelopeId, status] of decidedEscalations.entries()) {
      next = applyCardDecisionToMessage(next, 'escalation', envelopeId, status);
    }
    return next;
  });

  const existingTraces = (existingMessages ?? []).filter(
    (m) => m.messageId.startsWith('msg-esc-') && !enriched.some((s) => s.messageId === m.messageId),
  );
  if (existingTraces.length === 0) return enriched;
  return [...enriched, ...existingTraces].sort((a, b) => a.createdAt.localeCompare(b.createdAt));
}
