"""Port 10: AuditSink (sanitized local encrypted queue + optional corporate sink)."""

from __future__ import annotations

from typing import Protocol, runtime_checkable

from panopockets.common.models import AuditEvent


@runtime_checkable
class AuditSink(Protocol):
    """Append-only sanitized audit log (never stores secrets or raw message bodies)."""

    async def record(self, event: AuditEvent) -> None:
        """Append a sanitized AuditEvent."""
        ...

    async def query(
        self,
        *,
        principal_id: str | None = None,
        category: str | None = None,
        limit: int = 100,
    ) -> list[AuditEvent]:
        """Query recent audit events matching optional filters."""
        ...

    async def flush(self) -> None:
        """Flush buffered audit records to persistent encrypted storage."""
        ...

    async def close(self) -> None:
        """Flush and release underlying sink resources."""
        ...
