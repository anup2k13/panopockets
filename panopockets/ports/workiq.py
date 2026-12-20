"""Port 7: WorkIQProvider (pinned Work IQ MCP behind Python Policy Proxy)."""

from __future__ import annotations

from typing import Protocol, runtime_checkable

from panopockets.common.models import DelegatedToken, WorkIQQueryResult


@runtime_checkable
class WorkIQProvider(Protocol):
    """Read-only v1 access to Microsoft 365 via policy-proxied Work IQ MCP."""

    async def start(self) -> None:
        """Start the supervised Work IQ MCP subprocess."""
        ...

    async def stop(self) -> None:
        """Terminate the Work IQ MCP subprocess cleanly."""
        ...

    async def health_check(self) -> bool:
        """Return True if Work IQ MCP is responsive."""
        ...

    async def get_schema(
        self,
        entity: str,
        *,
        token: DelegatedToken,
    ) -> WorkIQQueryResult:
        """Inspect allowlisted schema metadata for an M365 entity."""
        ...

    async def fetch(
        self,
        odata_path: str,
        *,
        token: DelegatedToken,
        select: tuple[str, ...] = (),
        top: int = 10,
    ) -> WorkIQQueryResult:
        """Execute a policy-capped read-only OData query (results tagged untrusted)."""
        ...

    async def ask(
        self,
        question: str,
        *,
        token: DelegatedToken,
    ) -> WorkIQQueryResult:
        """Execute a bounded Work IQ question (results tagged untrusted)."""
        ...
