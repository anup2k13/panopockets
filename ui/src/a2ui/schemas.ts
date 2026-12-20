import { z } from 'zod';

/**
 * Strict Zod schemas for the 12 locked Adobe Workfront / Spectrum A2UI components
 * plus safe structural Stack/Grid layout containers.
 * Uses Zod 3.25.x (matching @a2ui/react@0.17.1 & @a2ui/web_core@0.18.0 peerDep).
 */

const safeText = (max = 500) => z.string().max(max);
const safeId = () => z.string().min(1).max(128);
const isoDateOrText = () => z.string().max(64);
const nonEmptyText = (max = 200) => z.string().min(1).max(max);

export const ConditionCodeSchema = z.enum(['ON_TARGET', 'AT_RISK', 'IN_TROUBLE', 'UNKNOWN']);
export type ConditionCode = z.infer<typeof ConditionCodeSchema>;

export const StatusToneSchema = z.enum([
  'neutral',
  'info',
  'positive',
  'notice',
  'negative',
  'accent',
]);
export type StatusTone = z.infer<typeof StatusToneSchema>;

export const ConditionLightPropsSchema = z
  .object({
    condition: ConditionCodeSchema,
    label: nonEmptyText(64).optional(),
    compact: z.boolean().optional(),
  })
  .strict();
export type ConditionLightProps = z.infer<typeof ConditionLightPropsSchema>;

export const StatusBadgePropsSchema = z
  .object({
    code: nonEmptyText(32),
    label: nonEmptyText(64),
    equatesWith: safeText(32).optional(),
    tone: StatusToneSchema.default('neutral'),
  })
  .strict();
export type StatusBadgeProps = z.infer<typeof StatusBadgePropsSchema>;

export const SummaryMetricSchema = z
  .object({
    id: safeId(),
    label: nonEmptyText(80),
    value: z.union([z.string().max(32), z.number().finite()]),
    sublabel: safeText(80).optional(),
    tone: StatusToneSchema.default('neutral'),
    filterKey: safeText(64).optional(),
  })
  .strict();

export const WorkfrontSummaryBarPropsSchema = z
  .object({
    title: nonEmptyText(120).default('My Work Overview'),
    plannedHours: z.number().finite().min(0).max(1_000_000).optional(),
    actualHours: z.number().finite().min(0).max(1_000_000).optional(),
    metrics: z.array(SummaryMetricSchema).min(1).max(8),
    activeFilterKey: safeText(64).optional(),
    lastVerifiedSync: isoDateOrText().optional(),
  })
  .strict();
export type WorkfrontSummaryBarProps = z.infer<typeof WorkfrontSummaryBarPropsSchema>;

export const WorkfrontProjectCardPropsSchema = z
  .object({
    projectId: safeId(),
    refNumber: nonEmptyText(40),
    name: nonEmptyText(200),
    portfolioName: safeText(120).optional(),
    programName: safeText(120).optional(),
    ownerName: nonEmptyText(100),
    condition: ConditionCodeSchema,
    conditionLabel: safeText(64).optional(),
    status: StatusBadgePropsSchema,
    percentComplete: z.number().finite().min(0).max(100),
    plannedCompletionDate: isoDateOrText(),
    projectedCompletionDate: isoDateOrText(),
    varianceDays: z.number().finite().min(-10_000).max(10_000).optional(),
    plannedHours: z.number().finite().min(0).max(1_000_000).optional(),
    actualHours: z.number().finite().min(0).max(1_000_000).optional(),
    riskNote: safeText(400).optional(),
    workfrontUrl: z.string().max(2048).optional(),
  })
  .strict();
export type WorkfrontProjectCardProps = z.infer<typeof WorkfrontProjectCardPropsSchema>;

export const WorkListItemSchema = z
  .object({
    id: safeId(),
    entityType: z.enum(['project', 'task', 'issue']),
    refNumber: nonEmptyText(40),
    name: nonEmptyText(200),
    projectName: safeText(150).optional(),
    assignee: nonEmptyText(100),
    condition: ConditionCodeSchema,
    status: StatusBadgePropsSchema,
    priority: z.enum(['Urgent', 'High', 'Normal', 'Low']).default('Normal'),
    plannedCompletionDate: isoDateOrText(),
    projectedCompletionDate: isoDateOrText().optional(),
    varianceDays: z.number().finite().min(-10_000).max(10_000).optional(),
    percentComplete: z.number().finite().min(0).max(100).optional(),
    plannedHours: z.number().finite().min(0).max(100_000).optional(),
    actualHours: z.number().finite().min(0).max(100_000).optional(),
    description: safeText(1000).optional(),
    workfrontUrl: z.string().max(2048).optional(),
    tainted: z.boolean().optional(),
  })
  .strict();
export type WorkListItem = z.infer<typeof WorkListItemSchema>;

export const WorkfrontWorkListPropsSchema = z
  .object({
    title: nonEmptyText(140),
    caption: safeText(240).optional(),
    items: z.array(WorkListItemSchema).max(500),
    initialFilter: safeText(64).optional(),
    showEntityType: z.boolean().default(true),
  })
  .strict();
export type WorkfrontWorkListProps = z.infer<typeof WorkfrontWorkListPropsSchema>;

export const TimelineEntrySchema = z
  .object({
    id: safeId(),
    label: nonEmptyText(160),
    refNumber: safeText(40).optional(),
    owner: safeText(100).optional(),
    condition: ConditionCodeSchema,
    plannedStart: isoDateOrText(),
    plannedEnd: isoDateOrText(),
    projectedStart: isoDateOrText().optional(),
    projectedEnd: isoDateOrText().optional(),
    percentComplete: z.number().finite().min(0).max(100).optional(),
    overdue: z.boolean().default(false),
    milestone: z.boolean().default(false),
  })
  .strict();
export type TimelineEntry = z.infer<typeof TimelineEntrySchema>;

export const WorkfrontTimelinePropsSchema = z
  .object({
    title: nonEmptyText(140),
    rangeStart: isoDateOrText(),
    rangeEnd: isoDateOrText(),
    today: isoDateOrText().optional(),
    entries: z.array(TimelineEntrySchema).min(1).max(60),
  })
  .strict();
export type WorkfrontTimelineProps = z.infer<typeof WorkfrontTimelinePropsSchema>;

export const WorkfrontApprovalCardPropsSchema = z
  .object({
    approvalId: safeId(),
    targetType: z.enum(['project', 'task', 'issue', 'document', 'unknown']),
    targetId: safeId(),
    targetRefNumber: nonEmptyText(40),
    targetName: nonEmptyText(200),
    approverRole: nonEmptyText(100),
    requesterName: nonEmptyText(100),
    decisionDeadline: isoDateOrText(),
    stage: safeText(80).optional(),
    status: StatusBadgePropsSchema,
    reviewSummary: safeText(800).optional(),
    readOnlyNotice: safeText(200).optional(),
    workfrontUrl: z.string().max(2048).optional(),
  })
  .strict();
export type WorkfrontApprovalCardProps = z.infer<typeof WorkfrontApprovalCardPropsSchema>;

export const ActionApprovalCardPropsSchema = z
  .object({
    intentId: safeId(),
    nonce: z.string().min(8).max(256),
    principalId: safeId(),
    actionType: nonEmptyText(100),
    targetLabel: nonEmptyText(200),
    targetRevision: safeText(80).optional(),
    canonicalParams: z.record(z.string(), z.unknown()),
    paramsSha256: z.string().min(16).max(128),
    expiresAt: isoDateOrText(),
    daemonAuthored: z.literal(true).default(true),
    status: z.enum(['pending', 'approved', 'rejected', 'expired']).default('pending'),
    isMockAction: z.boolean().default(true),
  })
  .strict();
export type ActionApprovalCardProps = z.infer<typeof ActionApprovalCardPropsSchema>;

export const EscalationSourceItemSchema = z
  .object({
    source: z.enum(['WORKFRONT', 'M365_WORKIQ', 'LOCAL_FILE', 'DAEMON', 'WORKFRONT_RECORD',
      'WORKFRONT_COMMENT', 'USER_INPUT', 'MAIN_DEEPAGENT', 'SYSTEM', 'CONTROL_PLANE']),
    resourceId: safeId(),
    label: nonEmptyText(160),
    bytes: z.number().int().min(0).max(100_000_000),
    classification: z.enum(['PUBLIC', 'INTERNAL', 'CONFIDENTIAL', 'RESTRICTED']),
    trusted: z.boolean(),
  })
  .strict();

export const EscalationConsentCardPropsSchema = z
  .object({
    envelopeId: safeId(),
    nonce: z.string().min(8).max(256),
    payloadSha256: z.string().min(16).max(128),
    destination: nonEmptyText(120).default('Remote Main DeepAgent'),
    goalSummary: nonEmptyText(300),
    totalBytes: z.number().int().min(0).max(100_000_000),
    maxBytes: z.number().int().min(1).max(100_000_000).default(16_384),
    tainted: z.boolean(),
    dlpBlocked: z.boolean().default(false),
    dlpBlockReason: safeText(240).optional(),
    sources: z.array(EscalationSourceItemSchema).max(50),
    redactedPayloadPreview: safeText(65_536),
    expiresAt: isoDateOrText(),
    status: z.enum(['pending', 'approved', 'rejected', 'expired', 'blocked']).default('pending'),
  })
  .strict();
export type EscalationConsentCardProps = z.infer<typeof EscalationConsentCardPropsSchema>;

export const TraceStepSchema = z
  .object({
    stepId: safeId(),
    label: nonEmptyText(160),
    state: z.enum(['pending', 'running', 'completed', 'failed', 'cancelled']),
    durationMs: z.number().int().min(0).max(3_600_000).optional(),
    detail: safeText(300).optional(),
  })
  .strict();

export const TraceCitationSchema = z
  .object({
    id: safeId(),
    label: nonEmptyText(160),
    source: safeText(64),
    url: z.string().max(2048).optional(),
  })
  .strict();

export const DeepAgentTraceCardPropsSchema = z
  .object({
    runId: safeId(),
    threadId: safeId().optional(),
    status: z.enum(['queued', 'running', 'reconnecting', 'completed', 'failed', 'cancelled']),
    lastEventId: safeText(128).optional(),
    startedAt: isoDateOrText(),
    updatedAt: isoDateOrText().optional(),
    steps: z.array(TraceStepSchema).max(40),
    citations: z.array(TraceCitationSchema).max(30).default([]),
    summary: safeText(2000).optional(),
    reconnectCount: z.number().int().min(0).max(100).optional(),
  })
  .strict();
export type DeepAgentTraceCardProps = z.infer<typeof DeepAgentTraceCardPropsSchema>;

export const DatasetDiffEntrySchema = z
  .object({
    id: safeId(),
    kind: z.enum(['CREATED', 'UPDATED', 'TOMBSTONE']),
    dataset: nonEmptyText(64),
    entityId: safeId(),
    refNumber: safeText(40).optional(),
    label: nonEmptyText(180),
    fieldChanges: z.array(safeText(160)).max(12).default([]),
    syncTier: z.enum(['T1', 'T2', 'T3', 'DAILY']),
    detectedAt: isoDateOrText(),
    reason: safeText(200).optional(),
  })
  .strict();

export const DatasetDiffCardPropsSchema = z
  .object({
    title: nonEmptyText(140).default('Recent Sync Changes'),
    lastVerifiedSync: isoDateOrText(),
    upstreamFreshness: isoDateOrText().optional(),
    entries: z.array(DatasetDiffEntrySchema).max(100),
  })
  .strict();
export type DatasetDiffCardProps = z.infer<typeof DatasetDiffCardPropsSchema>;

export const WorkIQItemSchema = z
  .object({
    id: safeId(),
    kind: z.enum(['outlook_email', 'calendar_event', 'teams_thread', 'sharepoint_doc']),
    title: nonEmptyText(200),
    senderOrAuthor: safeText(120).optional(),
    timestamp: isoDateOrText(),
    excerpt: safeText(1500),
    classification: z.enum(['PUBLIC', 'INTERNAL', 'CONFIDENTIAL', 'RESTRICTED']).default('INTERNAL'),
    sourceUrl: z.string().max(2048).optional(),
  })
  .strict();

export const WorkIQContextCardPropsSchema = z
  .object({
    title: nonEmptyText(140).default('Microsoft Work IQ Context'),
    querySummary: safeText(240).optional(),
    items: z.array(WorkIQItemSchema).min(1).max(25),
    source: z.literal('M365_WORKIQ').default('M365_WORKIQ'),
    trusted: z.literal(false).default(false),
  })
  .strict();
export type WorkIQContextCardProps = z.infer<typeof WorkIQContextCardPropsSchema>;

export const StackPropsSchema = z
  .object({
    gap: z.enum(['sm', 'md', 'lg']).default('md'),
    direction: z.enum(['column', 'row']).default('column'),
  })
  .strict();

export const GridPropsSchema = z
  .object({
    columns: z.number().int().min(1).max(4).default(2),
    gap: z.enum(['sm', 'md', 'lg']).default('md'),
  })
  .strict();

export const CATALOG_SCHEMAS = {
  WorkfrontSummaryBar: WorkfrontSummaryBarPropsSchema,
  WorkfrontProjectCard: WorkfrontProjectCardPropsSchema,
  WorkfrontWorkList: WorkfrontWorkListPropsSchema,
  WorkfrontTimeline: WorkfrontTimelinePropsSchema,
  WorkfrontApprovalCard: WorkfrontApprovalCardPropsSchema,
  StatusBadge: StatusBadgePropsSchema,
  ConditionLight: ConditionLightPropsSchema,
  ActionApprovalCard: ActionApprovalCardPropsSchema,
  EscalationConsentCard: EscalationConsentCardPropsSchema,
  DeepAgentTraceCard: DeepAgentTraceCardPropsSchema,
  DatasetDiffCard: DatasetDiffCardPropsSchema,
  WorkIQContextCard: WorkIQContextCardPropsSchema,
  Stack: StackPropsSchema,
  Grid: GridPropsSchema,
} as const;

export type CatalogComponentName = keyof typeof CATALOG_SCHEMAS;

export const WORKFRONT_CATALOG_COMPONENT_NAMES: readonly CatalogComponentName[] = [
  'WorkfrontSummaryBar',
  'WorkfrontProjectCard',
  'WorkfrontWorkList',
  'WorkfrontTimeline',
  'WorkfrontApprovalCard',
  'StatusBadge',
  'ConditionLight',
  'ActionApprovalCard',
  'EscalationConsentCard',
  'DeepAgentTraceCard',
  'DatasetDiffCard',
  'WorkIQContextCard',
];
