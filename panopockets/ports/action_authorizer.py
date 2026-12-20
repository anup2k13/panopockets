"""Port 9: ActionAuthorizer (daemon-authored CSPRNG nonce HITL approval intents)."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Protocol, runtime_checkable

from panopockets.common.models import (
    ActionApprovalDecision,
    ActionIntent,
    ActionReceipt,
)


@runtime_checkable
class ActionAuthorizer(Protocol):
    """Manages immutable ActionIntents, nonce/hash verification, and single-use execution."""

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
        """Validate policy and mint an immutable daemon-owned ActionIntent."""
        ...

    async def get_intent(self, intent_id: str) -> ActionIntent | None:
        """Fetch an ActionIntent by ID."""
        ...

    async def decide_and_execute(
        self,
        decision: ActionApprovalDecision,
        *,
        session_generation: int,
    ) -> ActionReceipt:
        """Verify nonce, principal, params_sha256, expiry, and single-use before executing."""
        ...

    async def expire_stale_intents(self, *, now: datetime | None = None) -> int:
        """Mark expired pending intents and return count expired."""
        ...

    async def list_pending_intents(self, principal_id: str) -> list[ActionIntent]:
        """List non-expired pending intents belonging strictly to principal_id."""
        ...
