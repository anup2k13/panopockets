"""Port 6: LocalAgentRuntime (CopilotClient(mode='empty'), Gateway fallback, or Fake)."""

from __future__ import annotations

from collections.abc import AsyncIterator
from typing import Protocol, runtime_checkable

from panopockets.common.models import AgentTurnEvent, AgentTurnRequest, ToolResult


@runtime_checkable
class LocalAgentRuntime(Protocol):
    """Bounded local reasoning worker with zero ambient tools."""

    @property
    def provider_name(self) -> str:
        """Return runtime identifier (e.g., copilot_empty, corporate_gateway, sandbox_fake)."""
        ...

    async def health_check(self) -> bool:
        """Return True if the local runtime is authenticated and healthy."""
        ...

    def run_turn(self, request: AgentTurnRequest) -> AsyncIterator[AgentTurnEvent]:
        """Stream events for a bounded reasoning turn."""
        ...

    def submit_tool_results(
        self,
        thread_id: str,
        results: list[ToolResult],
    ) -> AsyncIterator[AgentTurnEvent]:
        """Resume a turn after CapabilityBroker executes allowlisted tool calls."""
        ...

    async def cancel_turn(self, thread_id: str) -> None:
        """Cancel any active reasoning turn on thread_id."""
        ...

    async def reset_session(self, thread_id: str) -> None:
        """Purge ephemeral runtime session state for thread_id."""
        ...

    async def shutdown(self) -> None:
        """Terminate subprocesses and release all runtime resources."""
        ...
