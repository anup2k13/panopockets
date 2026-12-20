export type AuthStatusKind = 'verified' | 'pending' | 'reauth_required' | 'expired' | 'error' | 'unavailable';

export interface AuthBindingStatus {
  domain: 'automation_auth' | 'github_copilot' | 'workiq_entra' | 'main_deepagent';
  displayName: string;
  status: AuthStatusKind;
  principalLabel: string | null;
  detail: string;
  expiresAt: string | null;
  actionRequired: boolean;
}

export interface AuthBindingsMap {
  automation_auth: AuthBindingStatus;
  github_copilot: AuthBindingStatus;
  workiq_entra: AuthBindingStatus;
  main_deepagent: AuthBindingStatus;
}

export interface WorkspaceInfo {
  path: string;
  label: string;
  readOnly: true;
  fileCount: number | null;
  selectedAt: string;
}

export interface SessionState {
  authenticated: boolean;
  principalId: string | null;
  displayName: string | null;
  email: string | null;
  sessionGeneration: number;
  offlineReadOnly: boolean;
  bundleVersion: number | null;
  bundleExpiresAt: string | null;
  authBindings: AuthBindingsMap;
  activeWorkspace: WorkspaceInfo | null;
  /** Daemon-provided link origin allowlist for A2UI links. */
  allowedLinkOrigins: string[];
}

export type FreshnessHealth = 'fresh' | 'syncing' | 'stale' | 'degraded' | 'offline_ro';

export interface FreshnessState {
  lastVerifiedSync: string | null;
  upstreamFreshness: string | null;
  syncTier: 'T1' | 'T2' | 'T3' | 'DAILY' | 'OFFLINE';
  health: FreshnessHealth;
  nextPollInSeconds: number | null;
  activeRecordCount: number | null;
  lastTombstoneAt: string | null;
  warning: string | null;
}

export type DataClassification = 'PUBLIC' | 'INTERNAL' | 'CONFIDENTIAL' | 'RESTRICTED';

export type ProvenanceSource =
  | 'WORKFRONT'
  | 'M365_WORKIQ'
  | 'LOCAL_FILE'
  | 'MAIN_DEEPAGENT'
  | 'DAEMON';

export interface ProvenanceRef {
  source: ProvenanceSource;
  resourceId: string;
  label: string;
  trusted: boolean;
  classification?: DataClassification;
}

export interface AttachmentRef {
  attachmentId: string;
  name: string;
  sizeBytes: number;
  mimeType: string;
  sha256?: string;
  source: 'LOCAL_FILE';
  trusted: false;
}

export interface ThreadSummary {
  threadId: string;
  title: string;
  updatedAt: string;
  unreadCount: number;
  hasTaint: boolean;
  activeEscalationRunId: string | null;
}

export interface ChatMessage {
  messageId: string;
  threadId: string;
  role: 'user' | 'assistant' | 'daemon' | 'system';
  text: string;
  createdAt: string;
  tainted: boolean;
  sources: ProvenanceRef[];
  attachments: AttachmentRef[];
  a2uiSurface: A2UISurfaceEnvelope | null;
  surfaces?: A2UISurfaceEnvelope[];
}

export interface ProactiveAlert {
  alertId: string;
  ruleId: string;
  severity: 'info' | 'warning' | 'critical';
  entityType: 'project' | 'task' | 'issue' | 'approval' | 'note';
  entityId: string;
  refNumber: string | null;
  title: string;
  summary: string;
  detectedAt: string;
  acknowledged: boolean;
  threadId: string | null;
}

export interface A2UISurfaceNode {
  id: string;
  component: string;
  props: Record<string, unknown>;
  children?: A2UISurfaceNode[];
}

export interface A2UISurfaceEnvelope {
  surfaceId: string;
  protocolVersion: string;
  catalogId: string;
  dataModel?: Record<string, unknown>;
  root: A2UISurfaceNode;
  generatedBy: 'daemon' | 'main_deepagent' | 'assistant';
  generatedAt: string;
}

export interface A2UIActionDispatch {
  surfaceId: string;
  componentId: string;
  actionName: string;
  context: Record<string, unknown>;
  sendDataModel: boolean;
  nonce?: string;
  paramsSha256?: string;
}

export interface ActionApprovalDecision {
  intentId: string;
  nonce: string;
  paramsSha256: string;
  decision: 'approve' | 'reject';
}

export interface EscalationConsentDecision {
  envelopeId: string;
  nonce: string;
  payloadSha256: string;
  decision: 'approve' | 'reject';
}

export interface EscalationStreamEvent {
  eventId: string;
  seq: number;
  runId: string;
  remoteThreadId: string;
  localThreadId: string | null;
  envelopeId: string | null;
  eventType: string;
  payload: Record<string, unknown>;
  timestamp: string;
}

export type DaemonSSEEventType =
  | 'session.updated'
  | 'freshness.updated'
  | 'alert.created'
  | 'alert.acknowledged'
  | 'message.created'
  | 'message.delta'
  | 'surface.updated'
  | 'escalation.progress'
  | 'escalation.completed'
  | 'auth.reauth_required'
  | 'bundle.degraded'
  | 'heartbeat.ping';

export interface DaemonSSEEvent<T = unknown> {
  id: string;
  type: DaemonSSEEventType;
  sessionGeneration: number;
  data: T;
}

export interface SendMessagePayload {
  threadId: string;
  text: string;
  attachmentIds: string[];
}

export interface WorkspacePickResponse {
  workspace: WorkspaceInfo;
}

export interface BootstrapSnapshot {
  session: SessionState;
  freshness: FreshnessState;
  threads: ThreadSummary[];
  alerts: ProactiveAlert[];
}
