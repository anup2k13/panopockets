"""Daemon-owned ActionAuthorizer: CSPRNG nonce + canonical param hash + single-use HITL intents."""

from __future__ import annotations

import asyncio
import hmac
import uuid
from collections.abc import Awaitable, Callable, Iterable
from datetime import UTC, datetime, timedelta
from typing import Any

from panopockets.common.crypto import (
    canonical_json_bytes,
    generate_csprng_hex,
    sha256_hex,
)
from panopockets.common.models import (
    ActionApprovalDecision,
    ActionIntent,
    ActionReceipt,
    ActionStatus,
    AuditEvent,
    AuditOutcome,
    OfflineMode,
)
from panopockets.ports.audit import AuditSink

DEFAULT_ALLOWED_MOCK_ACTIONS: frozenset[str] = frozenset(
    {
        "mock_update_task_status",
        "mock_add_task_comment",
        "mock_approve_workfront_item",
    }
)

ActionHandler = Callable[[ActionIntent], Awaitable[str]]


class ActionAuthorizerError(RuntimeError):
    """Base error for daemon-owned HITL ActionAuthorizer."""


class ActionPolicyError(ActionAuthorizerError, PermissionError):
    """Raised when proposing a disallowed or live corporate mutation in v1."""


class ActionIntentNotFoundError(ActionAuthorizerError, LookupError):
    """Raised when referencing an unknown ActionIntent ID."""


class ActionVerificationError(ActionAuthorizerError, PermissionError):
    """Raised on nonce mismatch, param-hash tampering, expiry, principal mismatch, or replay."""


def _ensure_utc(dt: datetime) -> datetime:
    return dt.replace(tzinfo=UTC) if dt.tzinfo is None else dt.astimezone(UTC)


class DaemonActionAuthorizer:
    """Implements the ActionAuthorizer port with immutable daemon-authored intents.

    The LLM may ONLY call `propose_action(...)`; it can never directly execute a
    mutation or author the displayed card fields.
    """

    def __init__(
        self,
        *,
        allowed_action_types: Iterable[str] | None = None,
        live_mutations_enabled: bool = False,
        handlers: dict[str, ActionHandler] | None = None,
        audit_sink: AuditSink | None = None,
        offline_mode_provider: Callable[[], OfflineMode] | None = None,
    ) -> None:
        self._allowed_actions = frozenset(allowed_action_types or DEFAULT_ALLOWED_MOCK_ACTIONS)
        self._live_mutations_enabled = live_mutations_enabled
        self._handlers: dict[str, ActionHandler] = dict(handlers or {})
        self._audit_sink = audit_sink
        self._offline_mode_provider = offline_mode_provider

        self._lock = asyncio.Lock()
        self._intents: dict[str, ActionIntent] = {}
        self._receipts_by_intent: dict[str, ActionReceipt] = {}
        self._executed_idempotency_keys: set[str] = set()

    def register_handler(self, action_type: str, handler: ActionHandler) -> None:
        if action_type not in self._allowed_actions:
            raise ActionPolicyError(f"Cannot register handler for disallowed action {action_type!r}")
        self._handlers[action_type] = handler

    def update_policy(
        self,
        *,
        allowed_action_types: Iterable[str] | None = None,
        live_mutations_enabled: bool = False,
    ) -> None:
        """Hot-update action allowlist and live mutation flag from verified policy.yaml."""
        self._allowed_actions = frozenset(allowed_action_types or DEFAULT_ALLOWED_MOCK_ACTIONS)
        self._live_mutations_enabled = live_mutations_enabled

    async def _audit(
        self,
        *,
        principal_id: str,
        session_generation: int,
        action: str,
        outcome: AuditOutcome,
        intent_id: str,
        metadata: dict[str, Any] | None = None,
    ) -> None:
        if self._audit_sink is None:
            return
        await self._audit_sink.record(
            AuditEvent(
                event_id=f"act-{uuid.uuid4().hex[:12]}",
                timestamp=datetime.now(UTC),
                principal_id=principal_id,
                session_generation=session_generation,
                category="action_authorizer",
                action=action,
                outcome=outcome,
                intent_id=intent_id,
                metadata=metadata or {},
            )
        )

    async def propose_action(
        self,
        *,
        principal_id: str,
        session_generation: int,
        action_type: str,
        target_resource: str,
        canonical_params: dict[str, Any],
        target_revision: str | None = None,
        taint_triggered: bool = False,
        description: str = "",
        ttl_seconds: int = 300,
    ) -> ActionIntent:
        if self._offline_mode_provider and self._offline_mode_provider() == OfflineMode.READ_ONLY_OFFLINE:
            raise ActionPolicyError("Action proposals are disabled in read_only_offline mode")
        if not self._live_mutations_enabled and not action_type.startswith("mock_"):
            raise ActionPolicyError(
                f"Live corporate mutation {action_type!r} is disabled in Hardened v1"
            )
        if action_type not in self._allowed_actions:
            raise ActionPolicyError(
                f"Action type {action_type!r} is not on the signed policy allowlist"
            )
        if ttl_seconds < 1 or ttl_seconds > 3600:
            raise ValueError("ttl_seconds must be within [1, 3600]")

        canonical_bytes = canonical_json_bytes(canonical_params)
        params_sha256 = sha256_hex(canonical_bytes)
        now = datetime.now(UTC)
        intent = ActionIntent(
            intent_id=f"int-{uuid.uuid4().hex[:12]}",
            csprng_nonce=generate_csprng_hex(32),
            principal_id=principal_id,
            session_generation=session_generation,
            action_type=action_type,
            target_resource=target_resource,
            canonical_params=dict(canonical_params),
            params_sha256=params_sha256,
            target_revision=target_revision,
            taint_triggered=taint_triggered,
            created_at=now,
            expires_at=now + timedelta(seconds=ttl_seconds),
            status=ActionStatus.PENDING,
            description=description or f"Execute {action_type} on {target_resource}",
        )
        async with self._lock:
            self._intents[intent.intent_id] = intent

        await self._audit(
            principal_id=principal_id,
            session_generation=session_generation,
            action="propose",
            outcome=AuditOutcome.INFO,
            intent_id=intent.intent_id,
            metadata={
                "action_type": action_type,
                "params_sha256": params_sha256,
                "taint_triggered": taint_triggered,
            },
        )
        return intent

    async def get_intent(self, intent_id: str) -> ActionIntent | None:
        async with self._lock:
            return self._intents.get(intent_id)

    async def expire_stale_intents(self, *, now: datetime | None = None) -> int:
        ref = _ensure_utc(now or datetime.now(UTC))
        expired_count = 0
        async with self._lock:
            for iid, intent in list(self._intents.items()):
                if intent.status == ActionStatus.PENDING and ref >= _ensure_utc(intent.expires_at):
                    self._intents[iid] = intent.model_copy(update={"status": ActionStatus.EXPIRED})
                    expired_count += 1
        return expired_count

    async def list_pending_intents(self, principal_id: str) -> list[ActionIntent]:
        now = datetime.now(UTC)
        async with self._lock:
            return [
                intent
                for intent in self._intents.values()
                if intent.principal_id == principal_id
                and intent.status == ActionStatus.PENDING
                and now < _ensure_utc(intent.expires_at)
            ]

    async def decide_and_execute(
        self,
        decision: ActionApprovalDecision,
        *,
        session_generation: int,
    ) -> ActionReceipt:
        if self._offline_mode_provider and self._offline_mode_provider() == OfflineMode.READ_ONLY_OFFLINE:
            raise ActionPolicyError("Action approvals are disabled in read_only_offline mode")

        async with self._lock:
            intent = self._intents.get(decision.intent_id)
            if intent is None:
                raise ActionIntentNotFoundError(f"Unknown ActionIntent {decision.intent_id!r}")
            if intent.status != ActionStatus.PENDING:
                raise ActionVerificationError(
                    f"ActionIntent {intent.intent_id!r} already consumed (status={intent.status.value})"
                )
            if decision.principal_id != intent.principal_id:
                raise ActionVerificationError("Principal mismatch on ActionApprovalDecision")
            if session_generation != intent.session_generation:
                raise ActionVerificationError("Session generation mismatch on ActionApprovalDecision")
            if not hmac.compare_digest(decision.csprng_nonce, intent.csprng_nonce):
                raise ActionVerificationError("CSPRNG nonce mismatch on ActionApprovalDecision")
            if not hmac.compare_digest(decision.params_sha256, intent.params_sha256):
                raise ActionVerificationError("params_sha256 tamper mismatch on ActionApprovalDecision")

            decided_at = _ensure_utc(decision.decided_at)
            if decided_at >= _ensure_utc(intent.expires_at):
                self._intents[intent.intent_id] = intent.model_copy(
                    update={"status": ActionStatus.EXPIRED}
                )
                raise ActionVerificationError(f"ActionIntent {intent.intent_id!r} has expired")

            idempotency_key = sha256_hex(f"{intent.intent_id}|{intent.params_sha256}".encode())
            if not decision.approved:
                self._intents[intent.intent_id] = intent.model_copy(
                    update={"status": ActionStatus.REJECTED}
                )
                receipt = ActionReceipt(
                    receipt_id=f"rcp-{uuid.uuid4().hex[:12]}",
                    intent_id=intent.intent_id,
                    principal_id=intent.principal_id,
                    action_type=intent.action_type,
                    params_sha256=intent.params_sha256,
                    status=ActionStatus.REJECTED,
                    executed_at=decided_at,
                    idempotency_key=idempotency_key,
                    result_summary="Rejected by user.",
                )
                self._receipts_by_intent[intent.intent_id] = receipt
                reject_audit = True
            else:
                # Single-use consumption: mark APPROVED before executing handler.
                if idempotency_key in self._executed_idempotency_keys:
                    raise ActionVerificationError("Duplicate execution blocked by idempotency key")
                self._intents[intent.intent_id] = intent.model_copy(
                    update={"status": ActionStatus.APPROVED}
                )
                self._executed_idempotency_keys.add(idempotency_key)
                reject_audit = False

        if reject_audit:
            await self._audit(
                principal_id=intent.principal_id,
                session_generation=session_generation,
                action="reject",
                outcome=AuditOutcome.DENY,
                intent_id=intent.intent_id,
                metadata={"action_type": intent.action_type},
            )
            return receipt

        handler = self._handlers.get(intent.action_type)
        error_msg: str | None = None
        summary = ""
        final_status = ActionStatus.EXECUTED
        try:
            if handler is not None:
                summary = await handler(intent)
            else:
                summary = f"Mock-executed {intent.action_type} on {intent.target_resource}."
        except Exception as exc:
            final_status = ActionStatus.FAILED
            error_msg = str(exc)
            summary = f"Mock execution failed: {exc}"

        async with self._lock:
            self._intents[intent.intent_id] = intent.model_copy(update={"status": final_status})
            final_receipt = ActionReceipt(
                receipt_id=f"rcp-{uuid.uuid4().hex[:12]}",
                intent_id=intent.intent_id,
                principal_id=intent.principal_id,
                action_type=intent.action_type,
                params_sha256=intent.params_sha256,
                status=final_status,
                executed_at=datetime.now(UTC),
                idempotency_key=idempotency_key,
                result_summary=summary,
                error=error_msg,
            )
            self._receipts_by_intent[intent.intent_id] = final_receipt

        await self._audit(
            principal_id=intent.principal_id,
            session_generation=session_generation,
            action="execute" if final_status == ActionStatus.EXECUTED else "execute_failed",
            outcome=AuditOutcome.ALLOW if final_status == ActionStatus.EXECUTED else AuditOutcome.ERROR,
            intent_id=intent.intent_id,
            metadata={"action_type": intent.action_type, "idempotency_key": idempotency_key},
        )
        return final_receipt
