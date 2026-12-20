"""Strict Pydantic v2 domain models for PanoPockets."""

from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field


class Environment(StrEnum):
    SANDBOX = "sandbox"
    STAGING = "staging"
    PROD = "prod"


class TrustLevel(StrEnum):
    TRUSTED = "trusted"
    UNTRUSTED = "untrusted"


class TaintSource(StrEnum):
    SYSTEM = "system"
    CONTROL_PLANE = "control_plane"
    USER_INPUT = "user_input"
    WORKFRONT_RECORD = "workfront_record"
    WORKFRONT_COMMENT = "workfront_comment"
    M365_WORKIQ = "m365_workiq"
    LOCAL_FILE = "local_file"
    MAIN_DEEPAGENT = "main_deepagent"


class DataClassification(StrEnum):
    PUBLIC = "public"
    INTERNAL = "internal"
    CONFIDENTIAL = "confidential"
    RESTRICTED = "restricted"


CLASSIFICATION_RANK: dict[DataClassification, int] = {
    DataClassification.PUBLIC: 0,
    DataClassification.INTERNAL: 1,
    DataClassification.CONFIDENTIAL: 2,
    DataClassification.RESTRICTED: 3,
}


def max_classification(
    left: DataClassification,
    right: DataClassification,
) -> DataClassification:
    """Return the higher-sensitivity classification."""
    return left if CLASSIFICATION_RANK[left] >= CLASSIFICATION_RANK[right] else right


class WorkfrontEntityType(StrEnum):
    PORTFOLIO = "portfolio"
    PROGRAM = "program"
    PROJECT = "project"
    TASK = "task"
    ISSUE = "issue"
    APPROVAL = "approval"
    NOTE = "note"


class ConditionLevel(StrEnum):
    ON_TARGET = "on_target"
    AT_RISK = "at_risk"
    IN_TROUBLE = "in_trouble"
    UNKNOWN = "unknown"


class SyncTier(StrEnum):
    T1_HOT = "t1_hot"
    T2_TOMBSTONE = "t2_tombstone"
    T3_SIBLING = "t3_sibling"
    DAILY_RECONCILE = "daily_reconcile"


class DiffOperation(StrEnum):
    CREATED = "created"
    UPDATED = "updated"
    TOMBSTONE = "tombstone"


class ActionStatus(StrEnum):
    PENDING = "pending"
    APPROVED = "approved"
    REJECTED = "rejected"
    EXPIRED = "expired"
    EXECUTED = "executed"
    FAILED = "failed"


class EscalationStatus(StrEnum):
    PENDING_CONSENT = "pending_consent"
    APPROVED = "approved"
    DENIED = "denied"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"


class AuthDomain(StrEnum):
    AUTOMATION_AUTH = "automation_auth"
    GITHUB_COPILOT = "github_copilot"
    ENTRA_WORKIQ = "entra_workiq"
    MAIN_DEEPAGENT = "main_deepagent"


class RuntimeProviderType(StrEnum):
    COPILOT_EMPTY = "copilot_empty"
    CORPORATE_GATEWAY = "corporate_gateway"
    SANDBOX_FAKE = "sandbox_fake"


class OfflineMode(StrEnum):
    ONLINE = "online"
    READ_ONLY_OFFLINE = "read_only_offline"


class AuditOutcome(StrEnum):
    ALLOW = "allow"
    DENY = "deny"
    ERROR = "error"
    INFO = "info"


# ---------------------------------------------------------------------------
# Identity & Session Models
# ---------------------------------------------------------------------------


class Principal(BaseModel):
    """Authoritative corporate principal bound across all 4 auth domains."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    issuer: str = Field(min_length=1)
    tenant_id: str = Field(min_length=1)
    subject_oid: str = Field(min_length=1)
    opaque_id: str = Field(min_length=1)
    display_name: str = ""
    email: str = ""
    github_login: str | None = None
    github_enterprise_slug: str | None = None
    entra_tenant_id: str | None = None
    entra_oid: str | None = None


class AuthBindingStatus(BaseModel):
    """Status of one of the 4 bound identity domains."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    domain: AuthDomain
    authenticated: bool
    identity_summary: str = ""
    tenant_id: str | None = None
    expires_at: datetime | None = None
    error: str | None = None


class DelegatedToken(BaseModel):
    """Short-lived, per-user, audience- and scope-restricted delegated token."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    access_token: str = Field(min_length=1)
    token_type: str = "Bearer"
    audience: str = Field(min_length=1)
    scopes: tuple[str, ...] = ()
    principal_opaque_id: str = Field(min_length=1)
    issued_at: datetime
    expires_at: datetime
    jti: str = ""

    def is_expired(self, now: datetime | None = None) -> bool:
        ref = now or datetime.now(UTC)
        exp = self.expires_at if self.expires_at.tzinfo else self.expires_at.replace(tzinfo=UTC)
        return ref >= exp

    def __repr__(self) -> str:
        return (
            f"DelegatedToken(audience={self.audience!r}, scopes={self.scopes!r}, "
            f"principal_opaque_id={self.principal_opaque_id!r}, jti={self.jti!r}, "
            f"access_token='<redacted>')"
        )


class SessionContext(BaseModel):
    """Active user session stamped with a strictly monotonic session_generation."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    principal: Principal
    session_generation: int = Field(ge=1)
    started_at: datetime
    environment: Environment
    offline_mode: OfflineMode = OfflineMode.ONLINE
    auth_bindings: dict[AuthDomain, AuthBindingStatus] = Field(default_factory=dict)
    workspace_root: str | None = None


# ---------------------------------------------------------------------------
# Provenance & Taint Tracking Models
# ---------------------------------------------------------------------------


class TaintTag(BaseModel):
    """Provenance and trust tag attached to every context element."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    source: TaintSource
    trusted: bool
    classification: DataClassification = DataClassification.INTERNAL
    reason: str = ""


class ProvenanceChunk(BaseModel):
    """Content chunk carrying explicit source provenance and taint metadata."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    chunk_id: str = Field(min_length=1)
    source: TaintSource
    resource_id: str = Field(min_length=1)
    principal_id: str = Field(min_length=1)
    classification: DataClassification = DataClassification.INTERNAL
    fetched_at: datetime
    trusted: bool
    content: str
    metadata: dict[str, Any] = Field(default_factory=dict)
    sha256: str = ""


class TaintState(BaseModel):
    """Aggregated taint state across a conversation turn."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    has_tainted_input: bool = False
    sources: tuple[TaintSource, ...] = ()
    highest_classification: DataClassification = DataClassification.PUBLIC
    chunk_ids: tuple[str, ...] = ()


# ---------------------------------------------------------------------------
# Workfront Domain & Sync Models
# ---------------------------------------------------------------------------


class WorkfrontStatusMeta(BaseModel):
    """Dynamic tenant/group custom Workfront status metadata."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    code: str = Field(min_length=1)
    label: str = Field(min_length=1)
    equates_with: str = Field(min_length=1)
    color_token: str = "neutral"
    group_id: str | None = None


class WorkfrontRecord(BaseModel):
    """Normalized Workfront domain record with projected content hash."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    record_id: str = Field(min_length=1)
    dataset_id: str = Field(min_length=1)
    entity_type: WorkfrontEntityType
    principal_id: str = Field(min_length=1)
    name: str
    ref_number: str | None = None
    parent_id: str | None = None
    portfolio_id: str | None = None
    program_id: str | None = None
    project_id: str | None = None
    status: str
    status_meta: WorkfrontStatusMeta | None = None
    condition: ConditionLevel = ConditionLevel.UNKNOWN
    percent_complete: float | None = Field(default=None, ge=0.0, le=100.0)
    planned_start_date: datetime | None = None
    planned_completion_date: datetime | None = None
    projected_completion_date: datetime | None = None
    planned_hours: float | None = None
    actual_hours: float | None = None
    priority: int | None = None
    owner_name: str | None = None
    assignee_names: tuple[str, ...] = ()
    last_update_date: datetime
    custom_de_fields: dict[str, Any] = Field(default_factory=dict)
    projected_hash: str = Field(pattern=r"^[0-9a-f]{64}$")
    raw_projected: dict[str, Any] = Field(default_factory=dict)
    tainted: bool = False


class DatasetDiff(BaseModel):
    """Structured sync diff emitted by T1/T2/T3 polling."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    diff_id: str = Field(min_length=1)
    dataset_id: str = Field(min_length=1)
    entity_type: WorkfrontEntityType
    record_id: str = Field(min_length=1)
    principal_id: str = Field(min_length=1)
    operation: DiffOperation
    sync_tier: SyncTier
    previous_hash: str | None = None
    new_hash: str | None = None
    changed_fields: tuple[str, ...] = ()
    detected_at: datetime
    server_timestamp: datetime | None = None
    dataset_revision: int = Field(ge=0, default=0)
    summary: str = ""


class FreshnessStatus(BaseModel):
    """Dual freshness telemetry shown in the Freshness Strip."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    dataset_id: str = Field(min_length=1)
    last_verified_sync_at: datetime | None = None
    upstream_freshness_at: datetime | None = None
    last_tombstone_scan_at: datetime | None = None
    last_error: str | None = None
    record_count: int = Field(ge=0, default=0)
    is_stale: bool = False
    rate_limited_until: datetime | None = None


class HeartbeatAlert(BaseModel):
    """Deterministic Stage-1 proactive alert."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    alert_id: str = Field(min_length=1)
    rule_id: str = Field(min_length=1)
    dataset_id: str = Field(min_length=1)
    dataset_revision: int = Field(ge=0)
    entity_id: str = Field(min_length=1)
    principal_id: str = Field(min_length=1)
    severity: Literal["info", "warning", "critical"] = "info"
    title: str
    summary: str
    created_at: datetime
    acknowledged: bool = False
    dedup_key: str = Field(min_length=1)


# ---------------------------------------------------------------------------
# Action HITL & Remote Main DeepAgent Escalation Models
# ---------------------------------------------------------------------------


class ActionIntent(BaseModel):
    """Immutable daemon-authored HITL approval intent."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    intent_id: str = Field(min_length=1)
    csprng_nonce: str = Field(min_length=32)
    principal_id: str = Field(min_length=1)
    session_generation: int = Field(ge=1)
    action_type: str = Field(min_length=1)
    target_resource: str = Field(min_length=1)
    canonical_params: dict[str, Any]
    params_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    target_revision: str | None = None
    taint_triggered: bool = False
    created_at: datetime
    expires_at: datetime
    status: ActionStatus = ActionStatus.PENDING
    description: str = ""


class ActionApprovalDecision(BaseModel):
    """User decision submitted against an immutable ActionIntent."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    intent_id: str = Field(min_length=1)
    csprng_nonce: str = Field(min_length=32)
    principal_id: str = Field(min_length=1)
    params_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    approved: bool
    decided_at: datetime
    comment: str = ""


class ActionReceipt(BaseModel):
    """Idempotent execution receipt for an approved/rejected ActionIntent."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    receipt_id: str = Field(min_length=1)
    intent_id: str = Field(min_length=1)
    principal_id: str = Field(min_length=1)
    action_type: str = Field(min_length=1)
    params_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    status: ActionStatus
    executed_at: datetime
    idempotency_key: str = Field(min_length=1)
    result_summary: str = ""
    error: str | None = None


class EscalationSourceRef(BaseModel):
    """Source summary displayed on the daemon-rendered EscalationConsentCard."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    source: TaintSource
    resource_id: str = Field(min_length=1)
    label: str
    byte_count: int = Field(ge=0)
    classification: DataClassification
    trusted: bool


class EscalationEnvelope(BaseModel):
    """Daemon-built minimal, redacted, consent-bound Main DeepAgent envelope."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    envelope_id: str = Field(min_length=1)
    csprng_nonce: str = Field(min_length=32)
    principal_id: str = Field(min_length=1)
    session_generation: int = Field(ge=1)
    thread_id: str = Field(min_length=1)
    destination: str = Field(min_length=1)
    goal_summary: str = Field(min_length=1)
    sources: tuple[EscalationSourceRef, ...] = ()
    redacted_excerpts: tuple[dict[str, Any], ...] = ()
    payload_bytes: int = Field(ge=0, le=16384)
    payload_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    highest_classification: DataClassification
    has_tainted_input: bool
    redaction_count: int = Field(ge=0, default=0)
    created_at: datetime
    expires_at: datetime
    status: EscalationStatus = EscalationStatus.PENDING_CONSENT


class EscalationEvent(BaseModel):
    """Resumable event streamed from Remote Main DeepAgent."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    event_id: str = Field(min_length=1)
    seq: int = Field(ge=0)
    run_id: str = Field(min_length=1)
    thread_id: str = Field(min_length=1)
    event_type: str = Field(min_length=1)
    payload: dict[str, Any] = Field(default_factory=dict)
    timestamp: datetime


# ---------------------------------------------------------------------------
# TUF-Lite Control Plane Models
# ---------------------------------------------------------------------------


TufRole = Literal["root", "targets", "timestamp"]


class KeyEntry(BaseModel):
    """Ed25519 public key entry registered in root.json."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    key_id: str = Field(min_length=1)
    keytype: Literal["ed25519"] = "ed25519"
    public_key_b64: str = Field(min_length=1)
    role: TufRole
    created_at: datetime
    expires_at: datetime | None = None
    revoked: bool = False
    revoked_at: datetime | None = None
    revocation_reason: str | None = None


class RoleThreshold(BaseModel):
    """Key IDs and signature threshold required for a TUF-Lite role."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    key_ids: tuple[str, ...] = Field(min_length=1)
    threshold: int = Field(ge=1)


class Signature(BaseModel):
    """Detached Ed25519 signature over canonical JSON."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    key_id: str = Field(min_length=1)
    sig_b64: str = Field(min_length=1)


class RootMeta(BaseModel):
    """Versioned root trust metadata pinning root, targets, and timestamp keys."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    schema_version: Literal["1.0"] = "1.0"
    root_version: int = Field(ge=1)
    tenant_id: str = Field(min_length=1)
    environment: Environment
    issued_at: datetime
    expires_at: datetime
    keys: dict[str, KeyEntry]
    roles: dict[TufRole, RoleThreshold]
    revoked_key_ids: tuple[str, ...] = ()


class BundleFileEntry(BaseModel):
    """Exact SHA-256 hash and byte size of a bundle file."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    size_bytes: int = Field(ge=0)


class BundleManifest(BaseModel):
    """Targets/release metadata describing an exact signed bundle."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    schema_version: Literal["1.0"] = "1.0"
    bundle_version: int = Field(ge=1)
    min_daemon_version: str = Field(min_length=1)
    tenant_id: str = Field(min_length=1)
    environment: Environment
    issued_at: datetime
    expires_at: datetime
    files: dict[str, BundleFileEntry]
    pinned_artifacts: dict[str, str] = Field(default_factory=dict)


class TimestampMeta(BaseModel):
    """Short-lived timestamp metadata preventing freeze and rollback attacks."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    schema_version: Literal["1.0"] = "1.0"
    timestamp_version: int = Field(ge=1)
    bundle_version: int = Field(ge=1)
    manifest_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    manifest_size_bytes: int = Field(ge=0)
    root_version: int = Field(ge=1)
    tenant_id: str = Field(min_length=1)
    environment: Environment
    issued_at: datetime
    expires_at: datetime


class SignedEnvelope(BaseModel):
    """Raw JSON signed envelope preserving exact signed dictionary for verification."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    signed: dict[str, Any]
    signatures: tuple[Signature, ...] = Field(min_length=1)


class ControlPlaneBundlePayload(BaseModel):
    """Downloaded raw TUF-Lite bundle prior to cryptographic verification."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    root: SignedEnvelope
    manifest: SignedEnvelope
    timestamp: SignedEnvelope
    files: dict[str, bytes]


class VerifiedBundle(BaseModel):
    """Bundle whose root chain, signatures, freshness, and exact file hashes passed."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    root: RootMeta
    manifest: BundleManifest
    timestamp: TimestampMeta
    file_contents: dict[str, bytes]
    verified_at: datetime


# ---------------------------------------------------------------------------
# Declarative Skill Models
# ---------------------------------------------------------------------------


class SkillManifest(BaseModel):
    """Strict YAML frontmatter capability manifest for declarative skills/*.md."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    dataset_id: str = Field(pattern=r"^[a-z][a-z0-9_\-]{1,63}$")
    schema_version: str = Field(min_length=1)
    domain: Literal["workfront"] = "workfront"
    entity_type: WorkfrontEntityType
    sync_tier: SyncTier
    dependencies: tuple[str, ...] = ()
    endpoint: str = Field(min_length=1)
    fields: tuple[str, ...] = Field(min_length=1)
    custom_de_fields: tuple[str, ...] = ()
    projected_hash_fields: tuple[str, ...] = Field(min_length=1)
    poll_interval_seconds: int = Field(ge=15, le=86400)
    tombstone_interval_seconds: int = Field(default=600, ge=60, le=86400)
    max_offline_age_hours: int = Field(ge=1, le=168)
    allowed_hosts: tuple[str, ...] = Field(min_length=1)
    classification: DataClassification = DataClassification.INTERNAL
    read_only: bool = True
    description: str = ""
    required_scopes: tuple[str, ...] = ()
    max_page_size: int = Field(default=2000, ge=1, le=2000)
    tainted_fields: tuple[str, ...] = ()


class ParsedSkill(BaseModel):
    """Parsed skill separating capability manifest from narrative Markdown body."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    manifest: SkillManifest
    markdown_body: str
    source_path: str | None = None
    raw_sha256: str = ""


# ---------------------------------------------------------------------------
# Audit & Port Support Models
# ---------------------------------------------------------------------------


class AuditEvent(BaseModel):
    """Sanitized audit record (must never include secrets or raw message bodies)."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    event_id: str = Field(min_length=1)
    timestamp: datetime
    principal_id: str | None = None
    session_generation: int | None = None
    category: str = Field(min_length=1)
    action: str = Field(min_length=1)
    outcome: AuditOutcome
    resource_id: str | None = None
    intent_id: str | None = None
    envelope_id: str | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)


class ToolDefinition(BaseModel):
    """Allowlisted tool exposed to LocalAgentRuntime."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    name: str = Field(min_length=1)
    description: str
    parameters_schema: dict[str, Any]


class ToolCall(BaseModel):
    """Tool invocation emitted by LocalAgentRuntime."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    call_id: str = Field(min_length=1)
    name: str = Field(min_length=1)
    arguments: dict[str, Any] = Field(default_factory=dict)


class ToolResult(BaseModel):
    """Result returned by CapabilityBroker to LocalAgentRuntime."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    call_id: str = Field(min_length=1)
    content: str
    is_error: bool = False
    provenance: tuple[ProvenanceChunk, ...] = ()


class AgentTurnRequest(BaseModel):
    """Bounded reasoning turn request sent to LocalAgentRuntime."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    thread_id: str = Field(min_length=1)
    principal_id: str = Field(min_length=1)
    session_generation: int = Field(ge=1)
    system_instructions: str
    messages: tuple[dict[str, Any], ...]
    tools: tuple[ToolDefinition, ...] = ()
    timeout_seconds: float = Field(default=60.0, gt=0.0, le=300.0)
    metadata: dict[str, Any] = Field(default_factory=dict)


class AgentTurnEvent(BaseModel):
    """Streaming event yielded by LocalAgentRuntime."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    event_type: Literal["text_delta", "tool_call", "completed", "error", "cancelled"]
    text: str = ""
    tool_call: ToolCall | None = None
    usage: dict[str, Any] = Field(default_factory=dict)
    error: str | None = None


class DatasetPage(BaseModel):
    """Paginated response page from DatasetSyncProvider delta polling."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    records: tuple[dict[str, Any], ...] = ()
    total_count: int | None = None
    has_more: bool = False
    next_first: int | None = None
    server_timestamp: datetime | None = None
    status_code: int = 200
    retry_after_seconds: float | None = None


class ManifestEntry(BaseModel):
    """Minimal (ID, lastUpdateDate) row returned by T2 Tombstone Manifest scans."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    record_id: str = Field(min_length=1)
    last_update_date: datetime


class ManifestPage(BaseModel):
    """Paginated response page from T2 Tombstone Manifest scan."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    entries: tuple[ManifestEntry, ...] = ()
    has_more: bool = False
    next_first: int | None = None
    server_timestamp: datetime | None = None
    status_code: int = 200


class WorkIQQueryResult(BaseModel):
    """Policy-proxied result from WorkIQProvider."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    tool_name: str = Field(min_length=1)
    data: dict[str, Any] = Field(default_factory=dict)
    provenance: tuple[ProvenanceChunk, ...] = ()
    needs_reauth: bool = False
    error_message: str | None = None


class EncryptedBlob(BaseModel):
    """AES-256-GCM encrypted payload stored in SQLite."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    ciphertext: bytes
    nonce: bytes
    aad: bytes
    key_domain: str
    schema_version: int = 1
