"""Remote Main DeepAgent Bridge implementing the mandatory 3-point escalation privacy contract.

Enforces PLAN.md Section 8.3:
1. Daemon builds minimal, secret/PII-redacted JSON envelope <= 16 KB (no full email bodies;
   Confidential+ blocked unconditionally by DLP — user consent cannot override).
2. Daemon renders immutable `EscalationConsentCard` bound to
   `sha256(canonical_payload) + csprng_nonce + expires_at + principal_id`.
   ANY tainted turn ALWAYS requires fresh explicit user confirmation (defeats prompt-injection
   auto-escalation).
3. Detached cancellable background execution (Lane 8) under Main DeepAgent's own auth
   (NEVER forwarding Copilot/GitHub/WorkIQ tokens!), attaching caller-attribution claim
   + `payload_sha256`, with `Last-Event-ID` SSE reconnect resume and sanitized audit receipt.
"""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import hmac
import json
import uuid
from collections.abc import AsyncIterator, Callable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx

from panopockets.common.crypto import (
    canonical_json_bytes,
    generate_csprng_hex,
    sha256_hex,
)
from panopockets.common.models import (
    AuditEvent,
    AuditOutcome,
    DataClassification,
    EscalationEnvelope,
    EscalationEvent,
    EscalationSourceRef,
    EscalationStatus,
    OfflineMode,
    Principal,
    ProvenanceChunk,
    TaintSource,
    max_classification,
)
from panopockets.common.tls import inject_corporate_tls
from panopockets.daemon.agent.a2ui_workfront import build_escalation_consent_card
from panopockets.daemon.agent.capability_broker import (
    DLPBlockedError,
    DLPPolicyConfig,
    detect_classification,
    scrub_secrets_and_pii,
)
from panopockets.ports.audit import AuditSink
from panopockets.ports.deepagent import MainDeepAgentProvider

MAX_ENVELOPE_BYTES = 16384  # 16 KiB hard ceiling per PLAN.md Section 8.3
MAX_EXCERPT_BYTES_PER_SOURCE = 2048
MAX_SOURCES = 20

_FORBIDDEN_HEADER_NAMES: frozenset[str] = frozenset(
    {"x-copilot-token", "x-github-token", "x-workiq-token"}
)


class EscalationError(RuntimeError):
    """Base error for Remote Main DeepAgent escalation."""


class EscalationDLPBlockedError(EscalationError, DLPBlockedError):
    """Raised when Confidential+ content blocks escalation unconditionally."""


class EscalationConsentError(EscalationError, PermissionError):
    """Raised on missing consent, nonce/hash/principal mismatch, expiry, or replay."""


class EscalationOfflineError(EscalationError, PermissionError):
    """Raised when attempting escalation while in read_only_offline mode."""


@dataclass(frozen=True)
class EscalationConsentDecision:
    """Explicit user consent submission bound to an immutable EscalationEnvelope."""

    envelope_id: str
    csprng_nonce: str
    principal_id: str
    payload_sha256: str
    approved: bool
    decided_at: datetime


@dataclass
class DetachedEscalationRun:
    """Handle for a detached resumable Lane-8 Remote Main DeepAgent escalation."""

    envelope_id: str
    thread_id: str
    run_id: str
    task: asyncio.Task[list[EscalationEvent]]
    events: list[EscalationEvent]
    last_event_id: str | None = None
    status: EscalationStatus = EscalationStatus.RUNNING


def _ensure_utc(dt: datetime) -> datetime:
    return dt.replace(tzinfo=UTC) if dt.tzinfo is None else dt.astimezone(UTC)


def _truncate_utf8(text: str, max_bytes: int) -> str:
    raw = text.encode("utf-8")
    if len(raw) <= max_bytes:
        return text
    return raw[:max_bytes].decode("utf-8", errors="ignore") + "...[truncated]"


def _sanitize_outgoing_headers(extra_headers: dict[str, str] | None) -> dict[str, str]:
    headers: dict[str, str] = {}
    for k, v in (extra_headers or {}).items():
        if k.lower() in _FORBIDDEN_HEADER_NAMES:
            raise PermissionError(f"Refusing to forward local credential header {k!r} to Main DeepAgent")
        if k.lower() == "authorization" and ("ghp_" in v or "github_pat_" in v):
            raise PermissionError("Refusing to forward GitHub/Copilot token to Main DeepAgent")
        headers[k] = v
    return headers


def _parse_sse_events(text: str) -> list[dict[str, Any]]:
    events: list[dict[str, Any]] = []
    cur_id: str | None = None
    cur_event: str | None = None
    data_lines: list[str] = []
    for raw_line in text.splitlines():
        line = raw_line.rstrip("\r")
        if not line:
            if data_lines:
                events.append(
                    {
                        "id": cur_id,
                        "event": cur_event,
                        "data": "\n".join(data_lines),
                    }
                )
            cur_id = None
            cur_event = None
            data_lines = []
            continue
        if line.startswith(":"):
            continue
        if line.startswith("id:"):
            cur_id = line[3:].strip()
        elif line.startswith("event:"):
            cur_event = line[6:].strip()
        elif line.startswith("data:"):
            data_lines.append(line[5:].lstrip(" "))
    if data_lines:
        events.append({"id": cur_id, "event": cur_event, "data": "\n".join(data_lines)})
    return events


class HttpMainDeepAgentProvider:
    """MainDeepAgentProvider HTTP+SSE client with Last-Event-ID auto-resume (no local token leak)."""

    def __init__(
        self,
        *,
        endpoint_url: str,
        service_auth_token: str | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
        max_reconnect_attempts: int = 3,
        connect_timeout_seconds: float = 10.0,
        stream_timeout_seconds: float = 90.0,
    ) -> None:
        inject_corporate_tls()
        self._endpoint_url = endpoint_url.rstrip("/")
        if service_auth_token and ("ghp_" in service_auth_token or "github_pat_" in service_auth_token):
            raise PermissionError("Main DeepAgent service_auth_token cannot be a GitHub/Copilot token")
        self._service_auth_token = service_auth_token
        self._max_reconnect_attempts = max(0, max_reconnect_attempts)
        self._client = httpx.AsyncClient(
            transport=transport,
            timeout=httpx.Timeout(stream_timeout_seconds, connect=connect_timeout_seconds),
            trust_env=True,
        )

    def _headers(self, *, last_event_id: str | None = None) -> dict[str, str]:
        headers: dict[str, str] = {}
        if self._service_auth_token:
            headers["Authorization"] = f"Bearer {self._service_auth_token}"
        if last_event_id:
            headers["Last-Event-ID"] = last_event_id
        return _sanitize_outgoing_headers(headers)

    async def create_thread(
        self,
        principal: Principal,
        *,
        metadata: dict[str, Any] | None = None,
    ) -> str:
        resp = await self._client.post(
            f"{self._endpoint_url}/threads",
            headers=self._headers(),
            json={"metadata": {"principal_opaque_id": principal.opaque_id, **(metadata or {})}},
        )
        resp.raise_for_status()
        return str(resp.json()["thread_id"])

    async def start_run(
        self,
        thread_id: str,
        envelope: EscalationEnvelope,
        *,
        attribution_claim: dict[str, Any],
    ) -> str:
        resp = await self._client.post(
            f"{self._endpoint_url}/threads/{thread_id}/runs",
            headers=self._headers(),
            json={
                "envelope": envelope.model_dump(mode="json"),
                "attribution_claim": attribution_claim,
            },
        )
        resp.raise_for_status()
        return str(resp.json()["run_id"])

    async def stream_run(
        self,
        thread_id: str,
        run_id: str,
        *,
        last_event_id: str | None = None,
    ) -> AsyncIterator[EscalationEvent]:
        cursor = last_event_id
        seen_ids: set[str] = set()
        attempts = 0
        url = f"{self._endpoint_url}/threads/{thread_id}/runs/{run_id}/stream"

        def _build_evt(frame: dict[str, Any]) -> EscalationEvent:
            raw_data = frame.get("data") or "{}"
            parsed = json.loads(raw_data)
            return EscalationEvent(
                event_id=str(
                    parsed.get("event_id")
                    or frame.get("id")
                    or f"{run_id}:{parsed.get('seq', 0)}"
                ),
                seq=int(parsed.get("seq", 0)),
                run_id=str(parsed.get("run_id") or run_id),
                thread_id=str(parsed.get("thread_id") or thread_id),
                event_type=str(parsed.get("event_type") or frame.get("event") or "message"),
                payload=dict(parsed.get("payload") or {}),
                timestamp=(
                    datetime.fromisoformat(str(parsed["timestamp"]).replace("Z", "+00:00"))
                    if parsed.get("timestamp")
                    else datetime.now(UTC)
                ),
            )

        while True:
            saw_terminal = False
            try:
                async with self._client.stream(
                    "GET",
                    url,
                    headers=self._headers(last_event_id=cursor),
                ) as resp:
                    resp.raise_for_status()
                    cur_id: str | None = None
                    cur_event: str | None = None
                    data_lines: list[str] = []
                    async for raw_line in resp.aiter_lines():
                        line = raw_line.rstrip("\r")
                        if not line:
                            if data_lines:
                                evt = _build_evt(
                                    {
                                        "id": cur_id,
                                        "event": cur_event,
                                        "data": "\n".join(data_lines),
                                    }
                                )
                                cur_id = None
                                cur_event = None
                                data_lines = []
                                if evt.event_id not in seen_ids:
                                    seen_ids.add(evt.event_id)
                                    cursor = evt.event_id
                                    yield evt
                                    if evt.event_type in (
                                        "run_completed",
                                        "run_cancelled",
                                        "run_failed",
                                    ):
                                        saw_terminal = True
                            continue
                        if line.startswith(":"):
                            continue
                        if line.startswith("id:"):
                            cur_id = line[3:].strip()
                        elif line.startswith("event:"):
                            cur_event = line[6:].strip()
                        elif line.startswith("data:"):
                            data_lines.append(line[5:].lstrip(" "))
                    # Flush trailing frame without final blank line.
                    if data_lines:
                        evt = _build_evt(
                            {
                                "id": cur_id,
                                "event": cur_event,
                                "data": "\n".join(data_lines),
                            }
                        )
                        if evt.event_id not in seen_ids:
                            seen_ids.add(evt.event_id)
                            cursor = evt.event_id
                            yield evt
                            if evt.event_type in ("run_completed", "run_cancelled", "run_failed"):
                                saw_terminal = True
            except httpx.HTTPError:
                if attempts >= self._max_reconnect_attempts:
                    raise
                attempts += 1
                await asyncio.sleep(0.05 * attempts)
                continue

            if saw_terminal:
                return
            if attempts >= self._max_reconnect_attempts:
                return
            attempts += 1
            await asyncio.sleep(0.02 * attempts)

    async def cancel_run(self, thread_id: str, run_id: str) -> None:
        resp = await self._client.post(
            f"{self._endpoint_url}/threads/{thread_id}/runs/{run_id}/cancel",
            headers=self._headers(),
        )
        resp.raise_for_status()

    async def get_run_status(self, thread_id: str, run_id: str) -> dict[str, Any]:
        resp = await self._client.get(
            f"{self._endpoint_url}/threads/{thread_id}/runs/{run_id}",
            headers=self._headers(),
        )
        resp.raise_for_status()
        return dict(resp.json())

    async def close(self) -> None:
        await self._client.aclose()


class DeepAgentEscalationBridge:
    """Enforces the 3-point escalation privacy contract & Lane-8 detached execution."""

    def __init__(
        self,
        provider: MainDeepAgentProvider,
        *,
        destination: str = "Remote Main DeepAgent",
        dlp_policy: DLPPolicyConfig | None = None,
        attribution_hmac_key: bytes | None = None,
        audit_sink: AuditSink | None = None,
        offline_mode_provider: Callable[[], OfflineMode] | None = None,
        consent_ttl_seconds: int = 300,
    ) -> None:
        self._provider = provider
        self._destination = destination
        self._dlp_policy = dlp_policy or DLPPolicyConfig()
        self._attribution_key = attribution_hmac_key or generate_csprng_hex(32).encode()
        self._audit_sink = audit_sink
        self._offline_mode_provider = offline_mode_provider
        self._consent_ttl_seconds = consent_ttl_seconds

        self._lock = asyncio.Lock()
        self._envelopes: dict[str, EscalationEnvelope] = {}
        self._active_runs: dict[str, DetachedEscalationRun] = {}

    async def _audit(
        self,
        *,
        principal_id: str,
        session_generation: int,
        action: str,
        outcome: AuditOutcome,
        envelope_id: str,
        metadata: dict[str, Any] | None = None,
    ) -> None:
        if self._audit_sink is None:
            return
        await self._audit_sink.record(
            AuditEvent(
                event_id=f"esc-{uuid.uuid4().hex[:12]}",
                timestamp=datetime.now(UTC),
                principal_id=principal_id,
                session_generation=session_generation,
                category="escalation",
                action=action,
                outcome=outcome,
                envelope_id=envelope_id,
                metadata=metadata or {},
            )
        )

    def _build_redacted_excerpts(
        self,
        chunks: Sequence[ProvenanceChunk],
    ) -> tuple[
        list[EscalationSourceRef],
        list[dict[str, Any]],
        DataClassification,
        bool,
        int,
    ]:
        sources: list[EscalationSourceRef] = []
        excerpts: list[dict[str, Any]] = []
        highest = DataClassification.PUBLIC
        has_tainted = False
        total_redactions = 0

        for chunk in chunks[:MAX_SOURCES]:
            inferred_cls = detect_classification(chunk.content, chunk.classification)
            highest = max_classification(highest, inferred_cls)
            if not chunk.trusted or chunk.source in (
                TaintSource.M365_WORKIQ,
                TaintSource.LOCAL_FILE,
                TaintSource.WORKFRONT_COMMENT,
            ):
                has_tainted = True

            # Never send full raw email bodies by default; strip & cap every excerpt.
            raw_content = chunk.content
            if chunk.source == TaintSource.M365_WORKIQ:
                raw_content = _truncate_utf8(raw_content, min(600, MAX_EXCERPT_BYTES_PER_SOURCE))
            else:
                raw_content = _truncate_utf8(raw_content, MAX_EXCERPT_BYTES_PER_SOURCE)

            scrubbed, count = scrub_secrets_and_pii(raw_content, self._dlp_policy)
            total_redactions += count
            byte_count = len(scrubbed.encode("utf-8"))

            sources.append(
                EscalationSourceRef(
                    source=chunk.source,
                    resource_id=chunk.resource_id,
                    label=str(chunk.metadata.get("filename") or chunk.resource_id),
                    byte_count=byte_count,
                    classification=inferred_cls,
                    trusted=chunk.trusted,
                )
            )
            excerpts.append(
                {
                    "source": chunk.source.value,
                    "resource_id": chunk.resource_id,
                    "classification": inferred_cls.value,
                    "trusted": chunk.trusted,
                    "excerpt": scrubbed,
                }
            )
        return sources, excerpts, highest, has_tainted, total_redactions

    async def prepare_escalation(
        self,
        *,
        principal: Principal,
        session_generation: int,
        thread_id: str,
        goal_summary: str,
        chunks: Sequence[ProvenanceChunk],
        force_tainted: bool = False,
    ) -> tuple[EscalationEnvelope, dict[str, Any]]:
        """Point 1 & Point 2: build minimal redacted envelope + daemon-authored consent card."""
        if self._offline_mode_provider and self._offline_mode_provider() == OfflineMode.READ_ONLY_OFFLINE:
            raise EscalationOfflineError("Escalations are disabled in read_only_offline mode")

        clean_goal, goal_redactions = scrub_secrets_and_pii(goal_summary, self._dlp_policy)
        clean_goal = _truncate_utf8(clean_goal, 500)
        goal_cls = detect_classification(goal_summary, DataClassification.PUBLIC)

        sources, excerpts, highest_cls, has_tainted, redaction_count = self._build_redacted_excerpts(
            chunks
        )
        highest_cls = max_classification(highest_cls, goal_cls)
        total_redactions = redaction_count + goal_redactions
        has_tainted = has_tainted or force_tainted

        # Hard <= 16 KB cap: trim excerpts deterministically if needed.
        def _payload_bytes() -> bytes:
            return canonical_json_bytes(
                {
                    "destination": self._destination,
                    "goal_summary": clean_goal,
                    "sources": [s.model_dump(mode="json") for s in sources],
                    "redacted_excerpts": excerpts,
                }
            )

        payload_raw = _payload_bytes()
        while len(payload_raw) > MAX_ENVELOPE_BYTES and excerpts:
            last = excerpts[-1]
            cur_text = str(last.get("excerpt", ""))
            if len(cur_text) > 128:
                last["excerpt"] = _truncate_utf8(cur_text, len(cur_text.encode("utf-8")) // 2)
            else:
                excerpts.pop()
                sources.pop()
            payload_raw = _payload_bytes()
        if len(payload_raw) > MAX_ENVELOPE_BYTES:
            clean_goal = _truncate_utf8(clean_goal, 128)
            payload_raw = _payload_bytes()

        payload_sha256 = sha256_hex(payload_raw)
        now = datetime.now(UTC)
        blocked_by_dlp = highest_cls in self._dlp_policy.blocked_outbound_classifications

        envelope = EscalationEnvelope(
            envelope_id=f"env-{uuid.uuid4().hex[:12]}",
            csprng_nonce=generate_csprng_hex(32),
            principal_id=principal.opaque_id,
            session_generation=session_generation,
            thread_id=thread_id,
            destination=self._destination,
            goal_summary=clean_goal,
            sources=tuple(sources),
            redacted_excerpts=tuple(excerpts),
            payload_bytes=len(payload_raw),
            payload_sha256=payload_sha256,
            highest_classification=highest_cls,
            has_tainted_input=has_tainted,
            redaction_count=total_redactions,
            created_at=now,
            expires_at=now + timedelta(seconds=self._consent_ttl_seconds),
            status=EscalationStatus.DENIED if blocked_by_dlp else EscalationStatus.PENDING_CONSENT,
        )
        async with self._lock:
            self._envelopes[envelope.envelope_id] = envelope

        card = build_escalation_consent_card(envelope, blocked_by_dlp=blocked_by_dlp)
        await self._audit(
            principal_id=principal.opaque_id,
            session_generation=session_generation,
            action="prepare_blocked_dlp" if blocked_by_dlp else "prepare_consent",
            outcome=AuditOutcome.DENY if blocked_by_dlp else AuditOutcome.INFO,
            envelope_id=envelope.envelope_id,
            metadata={
                "payload_bytes": envelope.payload_bytes,
                "highest_classification": highest_cls.value,
                "has_tainted_input": has_tainted,
                "redaction_count": total_redactions,
                "blocked_by_dlp": blocked_by_dlp,
            },
        )
        return envelope, card

    def _build_attribution_claim(
        self,
        principal: Principal,
        envelope: EscalationEnvelope,
    ) -> dict[str, Any]:
        claim: dict[str, Any] = {
            "issuer": principal.issuer,
            "tenant_id": principal.tenant_id,
            "subject_oid": principal.subject_oid,
            "payload_sha256": envelope.payload_sha256,
            "envelope_id": envelope.envelope_id,
        }
        sig = hmac.new(self._attribution_key, canonical_json_bytes(claim), hashlib.sha256).hexdigest()
        claim["signature_hmac_sha256"] = sig
        return claim

    async def get_envelope(self, envelope_id: str) -> EscalationEnvelope | None:
        async with self._lock:
            return self._envelopes.get(envelope_id)

    async def start_approved_escalation(
        self,
        *,
        principal: Principal,
        decision: EscalationConsentDecision,
        session_generation: int,
        on_event: Callable[[EscalationEvent], None] | None = None,
    ) -> DetachedEscalationRun:
        """Point 3: verify consent nonce/hash/DLP/expiry, then launch detached Lane-8 run."""
        if self._offline_mode_provider and self._offline_mode_provider() == OfflineMode.READ_ONLY_OFFLINE:
            raise EscalationOfflineError("Escalations are disabled in read_only_offline mode")

        async with self._lock:
            envelope = self._envelopes.get(decision.envelope_id)
            if envelope is None:
                raise EscalationConsentError(f"Unknown EscalationEnvelope {decision.envelope_id!r}")
            if envelope.highest_classification in self._dlp_policy.blocked_outbound_classifications:
                raise EscalationDLPBlockedError(
                    f"Escalation blocked by DLP ({envelope.highest_classification.value}); "
                    "user consent cannot override policy."
                )
            if envelope.status != EscalationStatus.PENDING_CONSENT:
                raise EscalationConsentError(
                    f"EscalationEnvelope {envelope.envelope_id!r} already consumed "
                    f"(status={envelope.status.value})"
                )
            if decision.principal_id != envelope.principal_id or principal.opaque_id != envelope.principal_id:
                raise EscalationConsentError("Principal mismatch on EscalationConsentDecision")
            if session_generation != envelope.session_generation:
                raise EscalationConsentError("Session generation mismatch on EscalationConsentDecision")
            if not hmac.compare_digest(decision.csprng_nonce, envelope.csprng_nonce):
                raise EscalationConsentError("CSPRNG nonce mismatch on EscalationConsentDecision")
            if not hmac.compare_digest(decision.payload_sha256, envelope.payload_sha256):
                raise EscalationConsentError("payload_sha256 mismatch on EscalationConsentDecision")
            if _ensure_utc(decision.decided_at) >= _ensure_utc(envelope.expires_at):
                self._envelopes[envelope.envelope_id] = envelope.model_copy(
                    update={"status": EscalationStatus.DENIED}
                )
                raise EscalationConsentError(f"EscalationEnvelope {envelope.envelope_id!r} expired")

            if not decision.approved:
                self._envelopes[envelope.envelope_id] = envelope.model_copy(
                    update={"status": EscalationStatus.DENIED}
                )
                denied = True
            else:
                self._envelopes[envelope.envelope_id] = envelope.model_copy(
                    update={"status": EscalationStatus.APPROVED}
                )
                denied = False

        if denied:
            await self._audit(
                principal_id=principal.opaque_id,
                session_generation=session_generation,
                action="consent_denied",
                outcome=AuditOutcome.DENY,
                envelope_id=envelope.envelope_id,
            )
            raise EscalationConsentError("User denied Main DeepAgent escalation consent")

        remote_thread_id = await self._provider.create_thread(
            principal,
            metadata={"local_thread_id": envelope.thread_id, "envelope_id": envelope.envelope_id},
        )
        attribution = self._build_attribution_claim(principal, envelope)
        run_id = await self._provider.start_run(
            remote_thread_id,
            envelope,
            attribution_claim=attribution,
        )

        collected: list[EscalationEvent] = []

        async def _runner() -> list[EscalationEvent]:
            try:
                async for evt in self._provider.stream_run(remote_thread_id, run_id):
                    collected.append(evt)
                    run_handle.last_event_id = evt.event_id
                    if on_event is not None:
                        on_event(evt)
                run_handle.status = EscalationStatus.COMPLETED
                async with self._lock:
                    self._envelopes[envelope.envelope_id] = envelope.model_copy(
                        update={"status": EscalationStatus.COMPLETED}
                    )
                await self._audit(
                    principal_id=principal.opaque_id,
                    session_generation=session_generation,
                    action="escalation_completed",
                    outcome=AuditOutcome.ALLOW,
                    envelope_id=envelope.envelope_id,
                    metadata={"run_id": run_id, "event_count": len(collected)},
                )
            except asyncio.CancelledError:
                run_handle.status = EscalationStatus.CANCELLED
                await self._provider.cancel_run(remote_thread_id, run_id)
                raise
            except Exception as exc:
                run_handle.status = EscalationStatus.FAILED
                await self._audit(
                    principal_id=principal.opaque_id,
                    session_generation=session_generation,
                    action="escalation_failed",
                    outcome=AuditOutcome.ERROR,
                    envelope_id=envelope.envelope_id,
                    metadata={"run_id": run_id, "error": str(exc)[:200]},
                )
                raise
            return collected

        task: asyncio.Task[list[EscalationEvent]] = asyncio.create_task(
            _runner(),
            name=f"panopockets-escalation-{run_id}",
        )
        run_handle = DetachedEscalationRun(
            envelope_id=envelope.envelope_id,
            thread_id=remote_thread_id,
            run_id=run_id,
            task=task,
            events=collected,
            status=EscalationStatus.RUNNING,
        )
        async with self._lock:
            self._active_runs[run_id] = run_handle
            self._envelopes[envelope.envelope_id] = envelope.model_copy(
                update={"status": EscalationStatus.RUNNING}
            )
        await self._audit(
            principal_id=principal.opaque_id,
            session_generation=session_generation,
            action="escalation_started",
            outcome=AuditOutcome.ALLOW,
            envelope_id=envelope.envelope_id,
            metadata={"run_id": run_id, "payload_sha256": envelope.payload_sha256},
        )
        return run_handle

    async def cancel_run(self, run_id: str) -> None:
        async with self._lock:
            handle = self._active_runs.get(run_id)
        if handle is None:
            return
        handle.task.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await handle.task
