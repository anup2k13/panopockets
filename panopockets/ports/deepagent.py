"""Port 8: MainDeepAgentProvider (Remote Main LangGraph DeepAgent as-is)."""

from __future__ import annotations

from collections.abc import AsyncIterator
from typing import Any, Protocol, runtime_checkable

from panopockets.common.models import EscalationEnvelope, EscalationEvent, Principal


@runtime_checkable
class MainDeepAgentProvider(Protocol):
    """Invokes Remote Main DeepAgent under Main's own auth with caller attribution."""

    async def create_thread(
        self,
        principal: Principal,
        *,
        metadata: dict[str, Any] | None = None,
    ) -> str:
        """Create an isolated remote thread and return its thread_id."""
        ...

    async def start_run(
        self,
        thread_id: str,
        envelope: EscalationEnvelope,
        *,
        attribution_claim: dict[str, Any],
    ) -> str:
        """Start a detached remote run from a user-approved EscalationEnvelope."""
        ...

    def stream_run(
        self,
        thread_id: str,
        run_id: str,
        *,
        last_event_id: str | None = None,
    ) -> AsyncIterator[EscalationEvent]:
        """Stream resumable events starting after last_event_id if provided."""
        ...

    async def cancel_run(self, thread_id: str, run_id: str) -> None:
        """Request cancellation of a running remote escalation."""
        ...

    async def get_run_status(self, thread_id: str, run_id: str) -> dict[str, Any]:
        """Return current remote run status metadata."""
        ...
