import { z } from 'zod';
import { UNAUTHENTICATED_SESSION } from './demoFixtures';
import { daemonSurfaces } from './daemonSurfaces';
import type {
  ChatMessage,
  EscalationStreamEvent,
  FreshnessState,
  ProactiveAlert,
  SessionState,
  ThreadSummary,
} from './types';

const id = z.string().min(1);
const syncSchema = z.object({
  last_verified_sync_at: z.string().nullable(),
  upstream_freshness: z.string().nullable(),
  datasets: z.record(z.object({
    record_count: z.number(),
    last_error: z.string().nullish(),
    is_stale: z.boolean(),
    last_tombstone_scan_at: z.string().nullish(),
  })).default({}),
});

export const statusSchema = z.object({
  session_generation: z.number().int(),
  session: z.object({ authenticated: z.boolean() }),
  read_only_offline: z.boolean(),
  allowed_link_origins: z.array(z.string()),
  bundle: z.object({ bundle_version: z.number().nullish(), expires_at: z.string().nullish() }),
  sync: syncSchema,
});

export function freshnessFromWire(input: unknown): FreshnessState {
  const sync = syncSchema.parse(input);
  const datasets = Object.values(sync.datasets);
  const offline = sync.upstream_freshness === 'offline';
  const warning = datasets.find(d => d.last_error)?.last_error ?? null;
  const stale = datasets.some(d => d.is_stale) || !sync.last_verified_sync_at;
  return {
    lastVerifiedSync: sync.last_verified_sync_at,
    upstreamFreshness: Number.isFinite(Date.parse(sync.upstream_freshness ?? ''))
      ? sync.upstream_freshness : null,
    syncTier: offline ? 'OFFLINE' : 'T1',
    health: offline ? 'offline_ro' : warning ? 'degraded' : stale ? 'stale' : 'fresh',
    nextPollInSeconds: null,
    activeRecordCount: datasets.reduce((sum, d) => sum + d.record_count, 0),
    lastTombstoneAt: datasets.map(d => d.last_tombstone_scan_at).filter(Boolean).sort().at(-1) ?? null,
    warning,
  };
}

const identitiesSchema = z.object({
  authenticated: z.boolean(),
  principal: z.object({ opaque_id: id, display_name: z.string().nullish(), email: z.string().nullish() }).nullable(),
  bindings: z.array(z.object({
    domain: z.enum(['automation_auth', 'github_copilot', 'entra_workiq', 'main_deepagent']),
    authenticated: z.boolean(),
    identity_summary: z.string(),
    expires_at: z.string().nullish(),
    error: z.string().nullish(),
  })),
});

export function sessionFromWire(status: z.infer<typeof statusSchema>, input: unknown): SessionState {
  const identities = identitiesSchema.parse(input);
  const authenticated = status.session.authenticated;
  if (authenticated !== identities.authenticated || (authenticated && !identities.principal)) {
    throw new Error('Session changed during sign-in. Check status again.');
  }
  const principal = authenticated ? identities.principal : null;
  const authBindings = { ...UNAUTHENTICATED_SESSION.authBindings };
  for (const binding of identities.bindings) {
    const key = binding.domain === 'entra_workiq' ? 'workiq_entra' : binding.domain;
    const verified = authenticated && binding.authenticated;
    authBindings[key] = {
      ...authBindings[key],
      status: binding.error ? 'error' : verified ? 'verified' : 'pending',
      detail: binding.error ?? authBindings[key].detail,
      principalLabel: verified ? binding.identity_summary : null,
      expiresAt: binding.expires_at ?? null,
      actionRequired: !verified,
    };
  }
  return {
    authenticated, authBindings,
    principalId: principal?.opaque_id ?? null,
    displayName: principal?.display_name ?? null,
    email: principal?.email ?? null,
    sessionGeneration: status.session_generation,
    offlineReadOnly: status.read_only_offline,
    bundleVersion: status.bundle.bundle_version ?? null,
    bundleExpiresAt: status.bundle.expires_at ?? null,
    activeWorkspace: null,
    allowedLinkOrigins: status.allowed_link_origins,
  };
}

export const threadSchema = z.object({
  thread_id: id, title: z.string(), created_at: id,
}).transform((t): ThreadSummary => ({
  threadId: t.thread_id, title: t.title, updatedAt: t.created_at,
  unreadCount: 0, hasTaint: false, activeEscalationRunId: null,
}));

export const alertSchema = z.object({
  alert_id: id, rule_id: id, dataset_id: id, entity_id: id,
  severity: z.enum(['info', 'warning', 'critical']),
  title: z.string(), summary: z.string(), created_at: id, acknowledged: z.boolean(),
}).transform((a): ProactiveAlert => ({
  alertId: a.alert_id, ruleId: a.rule_id, entityId: a.entity_id,
  entityType: a.dataset_id.includes('project') ? 'project' : a.dataset_id.includes('approval')
    ? 'approval' : a.dataset_id.includes('issue') ? 'issue' : a.dataset_id.includes('note') ? 'note' : 'task',
  title: a.title, summary: a.summary, severity: a.severity,
  detectedAt: a.created_at, acknowledged: a.acknowledged, refNumber: null, threadId: null,
}));

export const messageSchema = z.object({
  thread_id: id, message_id: id, created_at: id,
  role: z.enum(['user', 'assistant', 'daemon', 'system']), text: z.string(),
  tainted: z.boolean().optional(), attachment_ids: z.array(id).default([]),
  a2ui_surfaces: z.array(z.unknown()).default([]),
}).transform((m): ChatMessage => {
  const surfaces = daemonSurfaces(m.a2ui_surfaces, m.created_at);
  return {
    threadId: m.thread_id, messageId: m.message_id, role: m.role,
    text: m.text, createdAt: m.created_at, tainted: m.tainted ?? m.attachment_ids.length > 0,
    sources: [],
    attachments: m.attachment_ids.map((attachmentId) => ({
      attachmentId,
      name: attachmentId,
      sizeBytes: 0,
      mimeType: 'application/octet-stream',
      source: 'LOCAL_FILE' as const,
      trusted: false as const,
    })),
    a2uiSurface: surfaces[0] ?? null,
    surfaces,
  };
});

export const escalationStreamEventSchema = z.object({
  event_id: id.optional(),
  eventId: id.optional(),
  seq: z.number().int().default(0),
  run_id: id.optional(),
  runId: id.optional(),
  thread_id: id.optional(),
  remoteThreadId: id.optional(),
  local_thread_id: id.nullish(),
  localThreadId: id.nullish(),
  envelope_id: id.nullish(),
  envelopeId: id.nullish(),
  event_type: id.optional(),
  eventType: id.optional(),
  payload: z.record(z.unknown()).default({}),
  timestamp: z.string().optional(),
}).transform((e): EscalationStreamEvent => {
  const runId = e.runId ?? e.run_id;
  if (!runId) {
    throw new Error('Missing run_id in escalation stream event');
  }
  return {
    eventId: e.eventId ?? e.event_id ?? `${runId}:${e.seq}`,
    seq: e.seq,
    runId,
    remoteThreadId: e.remoteThreadId ?? e.thread_id ?? runId,
    localThreadId: e.localThreadId ?? e.local_thread_id ?? null,
    envelopeId: e.envelopeId ?? e.envelope_id ?? null,
    eventType: e.eventType ?? e.event_type ?? 'progress',
    payload: e.payload,
    timestamp: e.timestamp ?? new Date().toISOString(),
  };
});
