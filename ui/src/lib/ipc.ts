import type {
  ActionApprovalDecision,
  AttachmentRef,
  BootstrapSnapshot,
  DaemonSSEEvent,
  DaemonSSEEventType,
  EscalationConsentDecision,
  SendMessagePayload,
  WorkspacePickResponse,
} from './types';
import {
  alertSchema,
  escalationStreamEventSchema,
  freshnessFromWire,
  messageSchema,
  sessionFromWire,
  statusSchema,
  threadSchema,
} from './daemonWire';

const DEFAULT_BASE_URL = '/api/v1';
const MAX_SSE_BUFFER_BYTES = 1_048_576; // 1 MiB bounded stream buffer
const MAX_RECONNECT_ATTEMPTS = 6;
const BASE_RECONNECT_DELAY_MS = 1_000;
const MAX_RECONNECT_DELAY_MS = 30_000;

export interface DaemonClientOptions {
  baseUrl?: string;
  getToken: () => string | null;
  fetchImpl?: typeof fetch;
  onUnauthorized?: () => void;
}

export class DaemonApiError extends Error {
  readonly status: number;
  readonly code: string;

  constructor(message: string, status: number, code = 'API_ERROR') {
    super(message);
    this.name = 'DaemonApiError';
    this.status = status;
    this.code = code;
  }
}

interface NativeIpcBridge {
  getIpcToken?: () => string | null;
  pickWorkspaceFolder?: () => Promise<string | null>;
}

let inMemoryIpcToken: string | null = null;

/**
 * Sets the per-boot CSPRNG IPC bearer token in RAM only (never localStorage/URLs).
 */
export function setInMemoryIpcToken(token: string | null): void {
  inMemoryIpcToken = token;
}

export function getInMemoryIpcToken(): string | null {
  if (inMemoryIpcToken) {
    return inMemoryIpcToken;
  }
  if (typeof window !== 'undefined') {
    const bridge = (window as unknown as { __PANOPOCKETS_IPC__?: NativeIpcBridge })
      .__PANOPOCKETS_IPC__;
    const bridged = bridge?.getIpcToken?.();
    if (bridged && typeof bridged === 'string') {
      return bridged;
    }
  }
  return null;
}

/**
 * Verifies no bearer/IPC tokens ever leak into query parameters (PLAN.md §3.4).
 */
export function assertSafeRequestUrl(rawUrl: string): string {
  const parsed = new URL(
    rawUrl,
    typeof window !== 'undefined' ? window.location.origin : 'http://127.0.0.1:5173',
  );
  const forbiddenParams = ['token', 'access_token', 'bearer', 'ipc_token', 'auth', 'api_key', 'key'];
  for (const param of forbiddenParams) {
    if (parsed.searchParams.has(param)) {
      throw new Error(`Security policy violation: forbidden query param "${param}" in request URL.`);
    }
  }
  if (
    parsed.protocol !== 'http:' &&
    parsed.protocol !== 'https:'
  ) {
    throw new Error(`Security policy violation: unsupported protocol "${parsed.protocol}".`);
  }
  return parsed.toString();
}

export interface SSEStreamSubscription {
  close: () => void;
}

export interface SSEHandlers {
  onEvent: (event: DaemonSSEEvent) => void;
  onError?: (err: unknown) => void;
  onStateChange?: (state: 'connecting' | 'open' | 'reconnecting' | 'closed') => void;
  initialLastEventId?: string | null;
  getCurrentGeneration?: () => number;
}

const KNOWN_SSE_TYPES = new Set<DaemonSSEEventType>([
  'session.updated',
  'freshness.updated',
  'alert.created',
  'alert.acknowledged',
  'message.created',
  'message.delta',
  'surface.updated',
  'escalation.progress',
  'escalation.completed',
  'auth.reauth_required',
  'bundle.degraded',
  'heartbeat.ping',
]);

/**
 * Parses a single raw SSE frame (lines separated by \n, terminated by \n\n).
 */
export function parseSSEFrame(
  rawFrame: string,
  fallbackId: string,
): DaemonSSEEvent | null {
  let id = fallbackId;
  let eventName = 'message';
  const dataLines: string[] = [];

  for (const rawLine of rawFrame.split(/\r?\n/)) {
    if (!rawLine || rawLine.startsWith(':')) {
      continue;
    }
    const colonIdx = rawLine.indexOf(':');
    const field = colonIdx === -1 ? rawLine : rawLine.slice(0, colonIdx);
    const rawValue = colonIdx === -1 ? '' : rawLine.slice(colonIdx + 1);
    const value = rawValue.startsWith(' ') ? rawValue.slice(1) : rawValue;

    if (field === 'id') {
      id = value;
    } else if (field === 'event') {
      eventName = value;
    } else if (field === 'data') {
      dataLines.push(value);
    }
  }

  if (dataLines.length === 0) {
    return null;
  }

  const joined = dataLines.join('\n');
  let parsedData: unknown;
  try {
    parsedData = JSON.parse(joined);
  } catch {
    return null;
  }

  const record = typeof parsedData === 'object' && parsedData !== null
    ? (parsedData as Record<string, unknown>)
    : {};
  const resolvedType = (
    KNOWN_SSE_TYPES.has(eventName as DaemonSSEEventType)
      ? eventName
      : typeof record.type === 'string' && KNOWN_SSE_TYPES.has(record.type as DaemonSSEEventType)
        ? record.type
        : 'heartbeat.ping'
  ) as DaemonSSEEventType;

  const sessionGeneration =
    typeof record.sessionGeneration === 'number'
      ? record.sessionGeneration
      : typeof record.session_generation === 'number'
        ? record.session_generation
        : 0;

  let data: unknown = 'data' in record && 'session_generation' in record ? record.data : parsedData;
  if (typeof data === 'object' && data !== null) {
    try {
      if (resolvedType === 'message.created' && 'message' in data) data = messageSchema.parse(data.message);
      else if (resolvedType === 'freshness.updated' && 'datasets' in data) data = freshnessFromWire(data);
      else if (resolvedType === 'alert.created' && 'alert_id' in data) data = alertSchema.parse(data);
      else if (resolvedType === 'alert.acknowledged' && 'alert_id' in data && !('alertId' in data)) {
        data = { alertId: String((data as Record<string, unknown>).alert_id) };
      } else if (
        (resolvedType === 'escalation.progress' || resolvedType === 'escalation.completed') &&
        ('run_id' in data || 'runId' in data)
      ) {
        data = escalationStreamEventSchema.parse(data);
      } else if (resolvedType === 'surface.updated' && 'surfaces' in data) {
        // Already delivered as part of the authoritative message.created.
        return null;
      }
    } catch {
      return null;
    }
  }
  return {
    id,
    type: resolvedType,
    sessionGeneration,
    data,
  };
}

export function createDaemonClient(options: DaemonClientOptions) {
  const baseUrl = (options.baseUrl ?? DEFAULT_BASE_URL).replace(/\/+$/, '');
  const fetchFn = options.fetchImpl ?? globalThis.fetch.bind(globalThis);

  function buildHeaders(extra?: Record<string, string>): Headers {
    const headers = new Headers(extra);
    const token = options.getToken();
    if (token) {
      headers.set('Authorization', `Bearer ${token}`);
    } else if (import.meta.env.PANO_SANDBOX_BRIDGE) {
      headers.set('X-PanoPockets-Client', 'browser');
    }
    return headers;
  }

  async function requestJson<T>(
    path: string,
    init: RequestInit = {},
  ): Promise<T> {
    const safeUrl = assertSafeRequestUrl(`${baseUrl}${path}`);
    const headers = buildHeaders(
      init.headers instanceof Headers
        ? Object.fromEntries(init.headers.entries())
        : (init.headers as Record<string, string> | undefined),
    );
    if (init.body && !(init.body instanceof FormData) && !headers.has('Content-Type')) {
      headers.set('Content-Type', 'application/json');
    }
    headers.set('Accept', 'application/json');

    const response = await fetchFn(safeUrl, {
      ...init,
      headers,
      credentials: 'same-origin',
      referrerPolicy: 'no-referrer',
    });

    if (response.status === 401 || response.status === 423) {
      options.onUnauthorized?.();
    }

    if (!response.ok) {
      let message = `Request failed with HTTP ${response.status}`;
      let code = 'HTTP_ERROR';
      try {
        const body = (await response.json()) as { detail?: string; error?: string; code?: string };
        message = body.detail ?? body.error ?? message;
        code = body.code ?? code;
      } catch {
        // Keep generic message
      }
      throw new DaemonApiError(message, response.status, code);
    }

    if (response.status === 204) {
      return undefined as T;
    }

    return (await response.json()) as T;
  }

  /**
   * Opens an authenticated fetch-based SSE stream using `Authorization: Bearer` header.
   * NEVER places tokens in query strings.
   */
  function subscribeEvents(handlers: SSEHandlers): SSEStreamSubscription {
    let closed = false;
    let attempt = 0;
    let lastEventId = handlers.initialLastEventId ?? null;
    let activeController: AbortController | null = null;
    let reconnectTimer: ReturnType<typeof setTimeout> | null = null;

    const scheduleReconnect = () => {
      if (closed) return;
      if (attempt >= MAX_RECONNECT_ATTEMPTS) {
        handlers.onStateChange?.('closed');
        return;
      }
      const delay = Math.min(
        BASE_RECONNECT_DELAY_MS * 2 ** attempt,
        MAX_RECONNECT_DELAY_MS,
      );
      attempt += 1;
      handlers.onStateChange?.('reconnecting');
      reconnectTimer = setTimeout(() => {
        void connect();
      }, delay);
    };

    const connect = async () => {
      if (closed) return;
      handlers.onStateChange?.(attempt === 0 ? 'connecting' : 'reconnecting');
      const controller = new AbortController();
      activeController = controller;

      try {
        const safeUrl = assertSafeRequestUrl(`${baseUrl}/events/stream`);
        const extraHeaders: Record<string, string> = {
          Accept: 'text/event-stream',
          'Cache-Control': 'no-cache',
        };
        if (lastEventId) {
          extraHeaders['Last-Event-ID'] = lastEventId;
        }
        const headers = buildHeaders(extraHeaders);

        const response = await fetchFn(safeUrl, {
          method: 'GET',
          headers,
          signal: controller.signal,
          credentials: 'same-origin',
          referrerPolicy: 'no-referrer',
        });

        if (response.status === 401 || response.status === 403) {
          options.onUnauthorized?.();
          handlers.onError?.(new DaemonApiError('Unauthorized SSE stream', response.status, 'UNAUTHORIZED'));
          closed = true;
          handlers.onStateChange?.('closed');
          return;
        }

        if (!response.ok || !response.body) {
          throw new DaemonApiError(`SSE stream failed (${response.status})`, response.status, 'SSE_ERROR');
        }

        attempt = 0;
        handlers.onStateChange?.('open');

        const reader = response.body.getReader();
        const decoder = new TextDecoder('utf-8');
        let buffer = '';

        while (!closed) {
          const { done, value } = await reader.read();
          if (done) {
            break;
          }
          buffer += decoder.decode(value, { stream: true });

          if (buffer.length > MAX_SSE_BUFFER_BYTES) {
            buffer = '';
            throw new DaemonApiError('SSE buffer cap exceeded; resyncing.', 500, 'SSE_OVERFLOW');
          }

          let boundaryIdx = buffer.search(/\r?\n\r?\n/);
          while (boundaryIdx !== -1) {
            const sepMatch = buffer.slice(boundaryIdx).match(/^\r?\n\r?\n/);
            const sepLen = sepMatch ? sepMatch[0].length : 2;
            const rawFrame = buffer.slice(0, boundaryIdx);
            buffer = buffer.slice(boundaryIdx + sepLen);

            const parsed = parseSSEFrame(rawFrame, lastEventId ?? '');
            if (parsed) {
              if (parsed.id) {
                lastEventId = parsed.id;
              }
              const activeGen = handlers.getCurrentGeneration?.() ?? 0;
              if (activeGen && parsed.sessionGeneration && parsed.sessionGeneration !== activeGen) {
                if (parsed.sessionGeneration > activeGen) {
                  options.onUnauthorized?.();
                  controller.abort();
                  return;
                }
                continue;
              }
              handlers.onEvent(parsed);
            }

            boundaryIdx = buffer.search(/\r?\n\r?\n/);
          }
        }

        if (!closed) {
          scheduleReconnect();
        }
      } catch (err) {
        if (closed || (err instanceof DOMException && err.name === 'AbortError')) {
          return;
        }
        handlers.onError?.(err);
        scheduleReconnect();
      }
    };

    void connect();

    return {
      close: () => {
        closed = true;
        if (reconnectTimer) {
          clearTimeout(reconnectTimer);
          reconnectTimer = null;
        }
        activeController?.abort();
        handlers.onStateChange?.('closed');
      },
    };
  }

  const getStatus = async () => statusSchema.parse(await requestJson('/status'));
  const listThreads = async () => {
    const { threads } = await requestJson<{ threads: unknown }>('/threads');
    return { threads: threadSchema.array().parse(threads) };
  };
  async function getBootstrap(expectedGeneration?: number): Promise<BootstrapSnapshot> {
    const status = await getStatus();
    const authenticated = status.session.authenticated;
    const [identities, { threads }, { alerts }] = await Promise.all([
      requestJson('/auth/identities'),
      authenticated ? listThreads() : { threads: [] },
      authenticated ? requestJson<{ alerts: unknown }>('/alerts') : { alerts: [] },
    ]);
    const latest = await getStatus();
    if (status.session_generation !== latest.session_generation ||
        (expectedGeneration !== undefined && expectedGeneration !== latest.session_generation)) {
      throw new Error('Session changed. Check status again.');
    }
    return {
      session: sessionFromWire(latest, identities), freshness: freshnessFromWire(latest.sync),
      threads, alerts: alertSchema.array().parse(alerts),
    };
  }

  return {
    getStatus, getBootstrap,
    signIn: (personaHint?: string) =>
      requestJson<{ ok: boolean; session_generation: number }>('/auth/login', {
        method: 'POST',
        body: JSON.stringify(personaHint ? { persona_hint: personaHint } : {}),
      }),
    signOut: () =>
      requestJson<{ ok: boolean }>('/auth/logout', { method: 'POST' }),
    lockVault: () =>
      requestJson<{ ok: boolean }>('/auth/lock', { method: 'POST' }),
    listThreads,
    createThread: async (title?: string) => {
      const { thread } = await requestJson<{ thread: unknown }>('/threads', {
        method: 'POST',
        body: JSON.stringify({ title }),
      });
      return { thread: threadSchema.parse(thread) };
    },
    getThreadMessages: async (threadId: string) => {
      const { messages } = await requestJson<{ messages: unknown }>(
        `/threads/${encodeURIComponent(threadId)}/messages`,
      );
      return { messages: messageSchema.array().parse(messages) };
    },
    sendMessage: async (payload: SendMessagePayload) => {
      const { message } = await requestJson<{ message: unknown }>(
        `/threads/${encodeURIComponent(payload.threadId)}/messages`,
        {
          method: 'POST',
          body: JSON.stringify({
            text: payload.text,
            attachment_ids: payload.attachmentIds,
          }),
        },
      );
      return { message: messageSchema.parse(message) };
    },
    uploadAttachment: async (threadId: string, file: File): Promise<AttachmentRef> => {
      const formData = new FormData();
      formData.append('thread_id', threadId);
      formData.append('file', file, file.name);
      const res = await requestJson<{ attachment?: Record<string, unknown> } | Record<string, unknown>>(
        '/attachments',
        {
          method: 'POST',
          body: formData,
        },
      );
      const raw =
        'attachment' in res && res.attachment && typeof res.attachment === 'object'
          ? (res.attachment as Record<string, unknown>)
          : (res as Record<string, unknown>);
      return {
        attachmentId: String(raw.attachmentId ?? raw.attachment_id ?? ''),
        name: String(raw.name ?? file.name),
        sizeBytes: Number(raw.sizeBytes ?? raw.size_bytes ?? file.size),
        mimeType: String(raw.mimeType ?? raw.mime_type ?? file.type ?? 'application/octet-stream'),
        sha256: typeof raw.sha256 === 'string' ? raw.sha256 : undefined,
        source: 'LOCAL_FILE',
        trusted: false,
      };
    },
    pickWorkspace: async (): Promise<WorkspacePickResponse> => {
      if (typeof window !== 'undefined') {
        const bridge = (window as unknown as { __PANOPOCKETS_IPC__?: NativeIpcBridge })
          .__PANOPOCKETS_IPC__;
        const nativePath = await bridge?.pickWorkspaceFolder?.();
        if (bridge?.pickWorkspaceFolder && !nativePath) throw new Error('Workspace selection cancelled.');
        const { workspace } = await requestJson<{ workspace: { path: string; label: string; selected_at: string } }>('/workspace/select', {
          method: 'POST',
          body: JSON.stringify({ path: nativePath ?? undefined }),
        });
        return { workspace: { path: workspace.path, label: workspace.label, readOnly: true,
          fileCount: null, selectedAt: workspace.selected_at } };
      }
      throw new Error('Workspace selection requires a browser.');
    },
    acknowledgeAlert: (alertId: string) =>
      requestJson<{ ok: boolean }>(
        `/alerts/${encodeURIComponent(alertId)}/acknowledge`,
        { method: 'POST' },
      ),
    triggerSyncNow: () =>
      requestJson<{ ok: boolean }>('/sync/trigger', { method: 'POST' }),
    submitActionDecision: (decision: ActionApprovalDecision & { comment?: string }) =>
      requestJson<{
        ok: boolean;
        receipt: {
          intent_id?: string;
          status?: string;
          approved?: boolean;
          message?: string;
        };
      }>(
        `/actions/${encodeURIComponent(decision.intentId)}/decide`,
        {
          method: 'POST',
          body: JSON.stringify({
            csprng_nonce: decision.nonce,
            params_sha256: decision.paramsSha256,
            approved: decision.decision === 'approve',
            ...(decision.comment !== undefined ? { comment: decision.comment } : {}),
          }),
        },
      ),
    submitEscalationConsent: (decision: EscalationConsentDecision) =>
      requestJson<{
        ok: boolean;
        result: {
          envelope_id?: string;
          thread_id?: string;
          local_thread_id?: string | null;
          run_id?: string;
          status: string;
          approved?: boolean;
        };
      }>(
        `/escalations/${encodeURIComponent(decision.envelopeId)}/decide`,
        {
          method: 'POST',
          body: JSON.stringify({
            csprng_nonce: decision.nonce,
            payload_sha256: decision.payloadSha256,
            approved: decision.decision === 'approve',
          }),
        },
      ),
    cancelEscalation: (runId: string) =>
      requestJson<{ ok: boolean }>(
        `/escalations/${encodeURIComponent(runId)}/cancel`,
        { method: 'POST' },
      ),
    subscribeEvents,
  };
}

export type DaemonClient = ReturnType<typeof createDaemonClient>;
