import { z } from 'zod';
import { WORKFRONT_CATALOG_ID } from '../a2ui/catalog';
import type { A2UISurfaceEnvelope } from './types';

const object = z.record(z.unknown());
const surface = z.object({
  surfaceId: z.string().min(1),
  origin: z.literal('daemon'),
  sendDataModel: z.literal(false),
  components: z.array(z.object({
    component: z.string(),
    props: object,
    authoredBy: z.string().optional(),
    sendDataModel: z.literal(false),
  })).max(100),
});
const preview = z.object({
  goal_summary: z.string(),
  sources: z.array(z.object({
    source: z.string(), resource_id: z.string(), label: z.string(),
    classification: z.string(), trusted: z.boolean(), byte_count: z.number(),
  })),
});

type Fields = Record<string, unknown>;
function status(value: unknown) {
  const { code, label, equatesWith, colorToken } = object.parse(value);
  const tones: Record<string, string> = {
    blue: 'info', red: 'negative', green: 'positive', amber: 'notice', purple: 'accent',
  };
  return { code, label, equatesWith, tone: tones[String(colorToken)] ?? 'neutral' };
}

function condition(value: unknown) {
  return String(object.parse(value).condition).toUpperCase();
}

function normalizeWorkListEntityType(rowEntity: unknown, listKind: unknown): 'project' | 'task' | 'issue' {
  const candidate = rowEntity ?? (listKind !== 'mixed' ? listKind : undefined);
  if (candidate === 'project' || candidate === 'task' || candidate === 'issue') {
    return candidate;
  }
  return 'task';
}

function normalizeTraceStatus(value: unknown): 'queued' | 'running' | 'reconnecting' | 'completed' | 'failed' | 'cancelled' {
  const raw = String(value ?? 'running').toLowerCase();
  if (raw === 'queued' || raw === 'running' || raw === 'reconnecting' || raw === 'completed' || raw === 'failed' || raw === 'cancelled') {
    return raw;
  }
  if (raw === 'done' || raw === 'succeeded') return 'completed';
  if (raw === 'error') return 'failed';
  return 'running';
}

function normalizeTraceStepState(value: unknown): 'pending' | 'running' | 'completed' | 'failed' | 'cancelled' {
  const raw = String(value ?? 'running').toLowerCase();
  if (raw === 'pending' || raw === 'running' || raw === 'completed' || raw === 'failed' || raw === 'cancelled') {
    return raw;
  }
  if (raw === 'done') return 'completed';
  if (raw === 'active') return 'running';
  if (raw === 'error') return 'failed';
  return 'running';
}

function normalizeDiffKind(value: unknown): 'CREATED' | 'UPDATED' | 'TOMBSTONE' {
  const raw = String(value ?? 'UPDATED').toUpperCase();
  if (raw === 'CREATED' || raw === 'ADDED') return 'CREATED';
  if (raw === 'TOMBSTONE' || raw === 'DELETED' || raw === 'REMOVED') return 'TOMBSTONE';
  return 'UPDATED';
}

function normalizeDiffTier(value: unknown): 'T1' | 'T2' | 'T3' | 'DAILY' {
  const raw = String(value ?? 'T1').toUpperCase();
  if (raw === 'T1' || raw === 'T2' || raw === 'T3' || raw === 'DAILY') return raw;
  if (raw === 'RECONCILE') return 'DAILY';
  return 'T1';
}

// Convert only known daemon fields. The renderer still enforces the locked
// catalog, link policy and strict component schemas after this translation.
function propsFor(component: string, p: Fields, generatedAt: string): Fields {
  switch (component) {
    case 'WorkfrontSummaryBar': {
      const freshness = typeof p.freshness === 'object' && p.freshness !== null
        ? (p.freshness as Fields)
        : null;
      return {
        plannedHours: p.plannedHoursTotal,
        actualHours: p.actualHoursTotal,
        lastVerifiedSync: typeof freshness?.lastVerifiedSyncAt === 'string'
          ? freshness.lastVerifiedSyncAt
          : undefined,
        metrics: [
          { id: 'active', label: 'Active tasks', value: p.activeTasksCount },
          { id: 'overdue', label: 'Overdue tasks', value: p.overdueTasksCount },
          { id: 'risk', label: 'Projects at risk or in trouble', value: p.atRiskOrTroubleProjectsCount },
          { id: 'approvals', label: 'Pending approvals', value: p.pendingApprovalsCount },
        ],
      };
    }
    case 'WorkfrontProjectCard':
      return {
        projectId: p.projectId, refNumber: p.referenceNumber, name: p.name,
        portfolioName: p.portfolioName ?? undefined, programName: p.programName ?? undefined,
        ownerName: p.ownerName, condition: condition(p.condition), status: status(p.status),
        percentComplete: p.percentComplete, plannedCompletionDate: p.plannedCompletionDate ?? '',
        projectedCompletionDate: p.projectedCompletionDate ?? '', varianceDays: p.varianceDays ?? undefined,
        plannedHours: p.plannedHours ?? undefined, actualHours: p.actualHours ?? undefined,
        workfrontUrl: p.workfrontUrl ?? undefined,
      };
    case 'WorkfrontWorkList': {
      const rows = object.array().parse(p.rows);
      return {
        title: p.title,
        caption: rows.length > 500 ? `Showing 500 of ${rows.length} items` : undefined,
        items: rows.slice(0, 500).map(row => ({
          id: row.id,
          entityType: normalizeWorkListEntityType(row.entityType, p.entityKind),
          refNumber: row.referenceNumber,
          name: row.name, projectName: row.parentName ?? undefined, assignee: row.assigneeName,
          condition: condition(row.condition), status: status(row.status), priority: row.priority,
          plannedCompletionDate: row.dueDate ?? '', varianceDays: row.varianceDays ?? undefined,
          percentComplete: row.percentComplete ?? undefined, workfrontUrl: row.workfrontUrl ?? undefined,
        })),
      };
    }
    case 'WorkfrontTimeline':
      return {
        title: p.title, rangeStart: p.windowStart, rangeEnd: p.windowEnd, today: p.todayIso,
        entries: object.array().parse(p.bars).slice(0, 60).map(bar => ({
          id: bar.id, label: bar.label, plannedStart: bar.plannedStart, plannedEnd: bar.plannedEnd,
          projectedStart: bar.projectedStart ?? undefined, projectedEnd: bar.projectedEnd ?? undefined,
          condition: condition(bar.condition), percentComplete: bar.percentComplete, overdue: bar.isOverdue,
        })),
      };
    case 'WorkfrontApprovalCard': {
      const targets: Record<string, string> = { PROJ: 'project', TASK: 'task', OPTASK: 'issue', DOCU: 'document' };
      return {
        approvalId: p.approvalId, targetType: targets[String(p.targetObjectCode)] ?? 'unknown',
        targetId: p.targetId, targetRefNumber: p.targetId, targetName: p.targetName,
        approverRole: p.approverRole, requesterName: p.requesterName,
        decisionDeadline: p.decisionDeadline ?? '', status: status(p.status),
        reviewSummary: p.summaryNote ?? undefined, workfrontUrl: p.workfrontUrl ?? undefined,
      };
    }
    case 'WorkIQContextCard':
      return {
        title: p.title,
        trusted: p.trusted,
        source: p.provenanceSource,
        items: [{
          id: 'context',
          title: p.title,
          timestamp: typeof p.timestampUtc === 'string' ? p.timestampUtc : generatedAt,
          excerpt: p.excerpt,
          kind: p.itemKind === 'email' ? 'outlook_email' : p.itemKind === 'teams_message' ? 'teams_thread' : p.itemKind,
          senderOrAuthor: p.senderOrAuthor ?? undefined,
          sourceUrl: p.sourceUrl ?? undefined,
        }],
      };
    case 'ActionApprovalCard': {
      const { taintTriggered: _tainted, ...action } = p;
      return action;
    }
    case 'EscalationConsentCard': {
      const json = z.string().max(65536).parse(p.redactedPreviewJson);
      const payload = preview.parse(JSON.parse(json));
      const dlpBlocked = z.boolean().parse(p.blockedByDlp);
      return {
        envelopeId: p.envelopeId,
        nonce: p.nonce,
        payloadSha256: p.payloadSha256,
        destination: p.destination,
        goalSummary: payload.goal_summary || 'Escalate to Remote Main DeepAgent',
        totalBytes: p.byteCount,
        maxBytes: p.maxBytes,
        tainted: p.taintedTurn,
        dlpBlocked,
        dlpBlockReason: dlpBlocked
          ? 'Confidential or restricted content cannot be escalated. User consent cannot override DLP.'
          : undefined,
        status: dlpBlocked ? 'blocked' : 'pending',
        redactedPayloadPreview: json,
        expiresAt: p.expiresAt,
        sources: payload.sources.map(s => ({
          source: s.source.toUpperCase(), resourceId: s.resource_id, label: s.label, bytes: s.byte_count,
          classification: s.classification.toUpperCase(), trusted: s.trusted,
        })),
      };
    }
    case 'DeepAgentTraceCard': {
      const rawSteps = Array.isArray(p.steps) ? p.steps : [];
      const steps = rawSteps.slice(0, 40).map((item, idx) => {
        const s = object.parse(item);
        return {
          stepId: String(s.stepId ?? `step-${idx + 1}`),
          label: String(s.label ?? 'Execution step'),
          state: normalizeTraceStepState(s.state),
          durationMs: typeof s.durationMs === 'number' ? s.durationMs : undefined,
          detail: typeof s.detail === 'string' ? s.detail : undefined,
        };
      });
      const rawCitations = Array.isArray(p.evidenceCitations)
        ? p.evidenceCitations
        : Array.isArray(p.citations)
          ? p.citations
          : [];
      const citations = rawCitations.slice(0, 30).map((item, idx) => {
        if (typeof item === 'string') {
          return { id: `cit-${idx + 1}`, label: item, source: 'MAIN_DEEPAGENT' };
        }
        const c = object.parse(item);
        return {
          id: String(c.id ?? `cit-${idx + 1}`),
          label: String(c.label ?? 'Source'),
          source: String(c.source ?? 'MAIN_DEEPAGENT'),
          url: typeof c.url === 'string' ? c.url : undefined,
        };
      });
      const firstTs = rawSteps[0] && typeof rawSteps[0] === 'object' && rawSteps[0] !== null
        ? (rawSteps[0] as Fields).timestampUtc
        : undefined;
      const lastStep = rawSteps.length > 0 ? rawSteps[rawSteps.length - 1] : undefined;
      const lastTs = lastStep && typeof lastStep === 'object' && lastStep !== null
        ? (lastStep as Fields).timestampUtc
        : undefined;
      return {
        runId: p.runId,
        threadId: typeof p.threadId === 'string' ? p.threadId : undefined,
        status: normalizeTraceStatus(p.status),
        lastEventId: typeof p.lastEventId === 'string' ? p.lastEventId : undefined,
        startedAt: typeof p.startedAt === 'string'
          ? p.startedAt
          : typeof firstTs === 'string'
            ? firstTs
            : generatedAt,
        updatedAt: typeof p.updatedAt === 'string'
          ? p.updatedAt
          : typeof lastTs === 'string'
            ? lastTs
            : undefined,
        steps,
        citations,
        summary: typeof p.summary === 'string' ? p.summary : undefined,
        reconnectCount: typeof p.reconnectCount === 'number'
          ? p.reconnectCount
          : typeof p.reconnectAttempt === 'number'
            ? p.reconnectAttempt
            : undefined,
      };
    }
    case 'DatasetDiffCard': {
      const freshness = typeof p.freshness === 'object' && p.freshness !== null
        ? (p.freshness as Fields)
        : null;
      const rawChanges = Array.isArray(p.changes)
        ? p.changes
        : Array.isArray(p.entries)
          ? p.entries
          : [];
      const datasetLabel = typeof p.datasetId === 'string' ? p.datasetId : 'dataset';
      return {
        title: typeof p.title === 'string'
          ? p.title
          : typeof p.datasetId === 'string'
            ? `Recent Sync Changes · ${p.datasetId}`
            : 'Recent Sync Changes',
        lastVerifiedSync: typeof p.lastVerifiedSync === 'string'
          ? p.lastVerifiedSync
          : typeof freshness?.lastVerifiedSyncAt === 'string'
            ? freshness.lastVerifiedSyncAt
            : generatedAt,
        upstreamFreshness: typeof p.upstreamFreshness === 'string'
          ? p.upstreamFreshness
          : typeof freshness?.upstreamFreshnessAt === 'string'
            ? freshness.upstreamFreshnessAt
            : undefined,
        entries: rawChanges.slice(0, 100).map((item, idx) => {
          const d = object.parse(item);
          return {
            id: String(d.id ?? d.diffId ?? `diff-${idx + 1}`),
            kind: normalizeDiffKind(d.kind ?? d.changeType),
            dataset: String(d.dataset ?? d.entityType ?? datasetLabel),
            entityId: String(d.entityId ?? `rec-${idx + 1}`),
            refNumber: typeof d.refNumber === 'string' ? d.refNumber : undefined,
            label: String(d.label ?? d.summary ?? 'Dataset change'),
            fieldChanges: Array.isArray(d.fieldChanges)
              ? d.fieldChanges.filter((fc): fc is string => typeof fc === 'string').slice(0, 12)
              : [],
            syncTier: normalizeDiffTier(d.syncTier ?? d.tier),
            detectedAt: typeof d.detectedAt === 'string' ? d.detectedAt : generatedAt,
            reason: typeof d.reason === 'string' ? d.reason : undefined,
          };
        }),
      };
    }
    default: return p;
  }
}

export function daemonSurfaces(inputs: unknown[], generatedAt: string): A2UISurfaceEnvelope[] {
  const results: A2UISurfaceEnvelope[] = [];
  for (const input of inputs) {
    const parsed = surface.safeParse(input);
    if (!parsed.success) continue;
    const { surfaceId, components } = parsed.data;
    const children = components.flatMap(({ component, props, authoredBy }, index) => {
      if (['ActionApprovalCard', 'EscalationConsentCard'].includes(component) && authoredBy !== 'daemon') return [];
      if (component === 'WorkfrontTimeline' && Array.isArray(props.bars) && !props.bars.length) return [];
      try {
        return [{ id: `${surfaceId}-${index}`, component, props: propsFor(component, props, generatedAt) }];
      } catch {
        return [{ id: `${surfaceId}-${index}`, component, props }];
      }
    });
    if (children.length) results.push({
      surfaceId, generatedAt, generatedBy: 'daemon', catalogId: WORKFRONT_CATALOG_ID,
      protocolVersion: '1.0', root: { id: surfaceId, component: 'Stack', props: {}, children },
    });
  }
  return results;
}
