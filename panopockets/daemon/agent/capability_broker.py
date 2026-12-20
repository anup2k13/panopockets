"""CapabilityBroker: provenance, taint tracking, DLP scrubbing, classification, and offline gates."""

from __future__ import annotations

import re
import uuid
from collections.abc import Awaitable, Callable, Iterable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from panopockets.common.models import (
    AuditEvent,
    AuditOutcome,
    DataClassification,
    OfflineMode,
    ProvenanceChunk,
    TaintSource,
    TaintState,
    TaintTag,
    ToolCall,
    ToolResult,
    max_classification,
)
from panopockets.ports.audit import AuditSink

DEFAULT_SECRET_PATTERNS: tuple[str, ...] = (
    r"(?i)(bearer|token|api[_-]?key|secret|password)\s*[:=]\s*['\"]?[A-Za-z0-9._\-/+=]{16,}",
    r"-----BEGIN [A-Z ]*PRIVATE KEY-----",
    r"ghp_[A-Za-z0-9]{20,}",
    r"github_pat_[A-Za-z0-9_]{20,}",
    r"sk-[A-Za-z0-9]{20,}",
)

_SSN_RE = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
_CC_RE = re.compile(r"\b(?:\d[ -]*?){13,16}\b")
_RESTRICTED_LABEL_RE = re.compile(
    r"(?i)\b(classification|sensitivity|mip[_ -]?label)\s*[:=]\s*restricted\b"
)
_CONFIDENTIAL_LABEL_RE = re.compile(
    r"(?i)\b(classification|sensitivity|mip[_ -]?label)\s*[:=]\s*confidential\b"
)

DEFAULT_ALLOWLISTED_TOOLS: frozenset[str] = frozenset(
    {
        "query_workfront",
        "vfs_ls",
        "vfs_read",
        "vfs_grep",
        "read_workspace_file",
        "read_attachment",
        "workiq_fetch",
        "workiq_ask",
        "select_a2ui_view",
        "propose_action",
        "request_escalation",
    }
)


class CapabilityPolicyError(PermissionError):
    """Base error raised when CapabilityBroker blocks a tool or egress action."""


class OfflineModeBlockedError(CapabilityPolicyError):
    """Raised when LLM tool calls or mutations run in read_only_offline mode."""


class DLPBlockedError(CapabilityPolicyError):
    """Raised when Confidential+ classification blocks egress unconditionally."""


@dataclass(frozen=True)
class DLPPolicyConfig:
    """DLP redaction & classification gate configuration (mirrors policy.yaml)."""

    secret_patterns: tuple[str, ...] = DEFAULT_SECRET_PATTERNS
    redact_ssn: bool = True
    redact_credit_card: bool = True
    blocked_outbound_classifications: tuple[DataClassification, ...] = (
        DataClassification.CONFIDENTIAL,
        DataClassification.RESTRICTED,
    )
    compiled_secret_patterns: tuple[re.Pattern[str], ...] = field(init=False, repr=False)

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "compiled_secret_patterns",
            tuple(re.compile(p) for p in self.secret_patterns),
        )


def scrub_secrets_and_pii(
    text: str,
    policy: DLPPolicyConfig | None = None,
) -> tuple[str, int]:
    """Deterministically redact credentials, private keys, SSNs, and card numbers."""
    cfg = policy or DLPPolicyConfig()
    count = 0
    redacted = text

    for pattern in cfg.compiled_secret_patterns:
        redacted, n = pattern.subn("[REDACTED_SECRET]", redacted)
        count += n
    if cfg.redact_ssn:
        redacted, n = _SSN_RE.subn("[REDACTED_SSN]", redacted)
        count += n
    if cfg.redact_credit_card:
        redacted, n = _CC_RE.subn("[REDACTED_CARD]", redacted)
        count += n
    return redacted, count


def detect_classification(
    text: str,
    declared: DataClassification = DataClassification.INTERNAL,
) -> DataClassification:
    """Escalate sensitivity classification if MIP/classification markers appear in text."""
    result = declared
    if _RESTRICTED_LABEL_RE.search(text):
        result = max_classification(result, DataClassification.RESTRICTED)
    elif _CONFIDENTIAL_LABEL_RE.search(text):
        result = max_classification(result, DataClassification.CONFIDENTIAL)
    return result


def tag_for_source(
    source: TaintSource,
    *,
    classification: DataClassification = DataClassification.INTERNAL,
    reason: str = "",
) -> TaintTag:
    """Return canonical trust tag for a provenance source."""
    trusted = source in (TaintSource.SYSTEM, TaintSource.CONTROL_PLANE, TaintSource.WORKFRONT_RECORD)
    return TaintTag(
        source=source,
        trusted=trusted,
        classification=classification,
        reason=reason,
    )


class TurnProvenanceTracker:
    """Accumulates ProvenanceChunks and computes aggregated TaintState for a turn."""

    def __init__(self) -> None:
        self._chunks: list[ProvenanceChunk] = []
        self._sources: set[TaintSource] = set()
        self._has_tainted: bool = False
        self._highest: DataClassification = DataClassification.PUBLIC

    @property
    def chunks(self) -> tuple[ProvenanceChunk, ...]:
        return tuple(self._chunks)

    def add_chunk(self, chunk: ProvenanceChunk) -> None:
        inferred = detect_classification(chunk.content, chunk.classification)
        self._chunks.append(chunk)
        self._sources.add(chunk.source)
        self._highest = max_classification(self._highest, inferred)
        if not chunk.trusted or chunk.source in (
            TaintSource.M365_WORKIQ,
            TaintSource.LOCAL_FILE,
            TaintSource.WORKFRONT_COMMENT,
        ):
            self._has_tainted = True

    def add_chunks(self, chunks: Iterable[ProvenanceChunk]) -> None:
        for chunk in chunks:
            self.add_chunk(chunk)

    def mark_tainted(
        self,
        source: TaintSource,
        *,
        classification: DataClassification = DataClassification.INTERNAL,
    ) -> None:
        self._has_tainted = True
        self._sources.add(source)
        self._highest = max_classification(self._highest, classification)

    def snapshot(self) -> TaintState:
        return TaintState(
            has_tainted_input=self._has_tainted,
            sources=tuple(sorted(self._sources, key=lambda s: s.value)),
            highest_classification=self._highest,
            chunk_ids=tuple(c.chunk_id for c in self._chunks),
        )


ToolExecutor = Callable[[ToolCall], Awaitable[ToolResult]]


class CapabilityBroker:
    """Single deterministic enforcement chokepoint for every local agent tool call."""

    def __init__(
        self,
        *,
        allowlisted_tools: Iterable[str] | None = None,
        max_tool_calls_per_turn: int = 8,
        dlp_policy: DLPPolicyConfig | None = None,
        offline_mode: OfflineMode = OfflineMode.ONLINE,
        audit_sink: AuditSink | None = None,
    ) -> None:
        self._allowlist = frozenset(allowlisted_tools or DEFAULT_ALLOWLISTED_TOOLS)
        self._max_tool_calls_per_turn = max(1, max_tool_calls_per_turn)
        self._dlp_policy = dlp_policy or DLPPolicyConfig()
        self._offline_mode = offline_mode
        self._audit_sink = audit_sink

    @property
    def allowlisted_tools(self) -> frozenset[str]:
        return self._allowlist

    @property
    def dlp_policy(self) -> DLPPolicyConfig:
        return self._dlp_policy

    @property
    def offline_mode(self) -> OfflineMode:
        return self._offline_mode

    def set_offline_mode(self, mode: OfflineMode) -> None:
        self._offline_mode = mode

    def update_policy(
        self,
        *,
        allowlisted_tools: Iterable[str] | None = None,
        max_tool_calls_per_turn: int | None = None,
    ) -> None:
        """Hot-update tool allowlist and per-turn tool budget from verified signed policy."""
        if allowlisted_tools is not None:
            self._allowlist = frozenset(allowlisted_tools)
        if max_tool_calls_per_turn is not None:
            self._max_tool_calls_per_turn = max(1, int(max_tool_calls_per_turn))

    def is_outbound_blocked(self, classification: DataClassification) -> bool:
        return classification in self._dlp_policy.blocked_outbound_classifications

    def assert_outbound_allowed(self, classification: DataClassification) -> None:
        if self.is_outbound_blocked(classification):
            raise DLPBlockedError(
                f"Outbound egress blocked by DLP policy for classification "
                f"{classification.value!r} (user consent cannot override DLP)"
            )

    def assert_online_for_tool(self, tool_name: str) -> None:
        if self._offline_mode == OfflineMode.READ_ONLY_OFFLINE:
            raise OfflineModeBlockedError(
                f"Tool call {tool_name!r} blocked while daemon is in read_only_offline mode"
            )

    async def _audit(
        self,
        *,
        principal_id: str,
        session_generation: int,
        action: str,
        outcome: AuditOutcome,
        resource_id: str | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> None:
        if self._audit_sink is None:
            return
        await self._audit_sink.record(
            AuditEvent(
                event_id=f"brk-{uuid.uuid4().hex[:12]}",
                timestamp=datetime.now(UTC),
                principal_id=principal_id,
                session_generation=session_generation,
                category="capability_broker",
                action=action,
                outcome=outcome,
                resource_id=resource_id,
                metadata=metadata or {},
            )
        )

    async def authorize_and_execute(
        self,
        tool_call: ToolCall,
        executor: ToolExecutor,
        *,
        tracker: TurnProvenanceTracker,
        calls_used: int,
        principal_id: str,
        session_generation: int,
    ) -> ToolResult:
        """Enforce offline gate, tool allowlist, turn call budget, and taint recording."""
        if self._offline_mode == OfflineMode.READ_ONLY_OFFLINE:
            await self._audit(
                principal_id=principal_id,
                session_generation=session_generation,
                action=tool_call.name,
                outcome=AuditOutcome.DENY,
                metadata={"reason": "read_only_offline"},
            )
            return ToolResult(
                call_id=tool_call.call_id,
                content=f"Denied: tool '{tool_call.name}' is disabled in read_only_offline mode.",
                is_error=True,
            )

        if tool_call.name not in self._allowlist:
            await self._audit(
                principal_id=principal_id,
                session_generation=session_generation,
                action=tool_call.name,
                outcome=AuditOutcome.DENY,
                metadata={"reason": "not_allowlisted"},
            )
            return ToolResult(
                call_id=tool_call.call_id,
                content=f"Denied: tool '{tool_call.name}' is not on the CapabilityBroker allowlist.",
                is_error=True,
            )

        if calls_used >= self._max_tool_calls_per_turn:
            await self._audit(
                principal_id=principal_id,
                session_generation=session_generation,
                action=tool_call.name,
                outcome=AuditOutcome.DENY,
                metadata={"reason": "tool_budget_exceeded", "limit": self._max_tool_calls_per_turn},
            )
            return ToolResult(
                call_id=tool_call.call_id,
                content="Denied: max tool calls per turn exceeded.",
                is_error=True,
            )

        result = await executor(tool_call)
        if result.provenance:
            tracker.add_chunks(result.provenance)

        await self._audit(
            principal_id=principal_id,
            session_generation=session_generation,
            action=tool_call.name,
            outcome=AuditOutcome.ERROR if result.is_error else AuditOutcome.ALLOW,
            metadata={
                "provenance_count": len(result.provenance),
                "has_tainted_input": tracker.snapshot().has_tainted_input,
            },
        )
        return result
