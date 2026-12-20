"""Port 5: DatasetSyncProvider (polling-only Workfront REST / central change-detector)."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Protocol, runtime_checkable

from panopockets.common.models import (
    DatasetPage,
    DelegatedToken,
    ManifestPage,
    SkillManifest,
    WorkfrontStatusMeta,
)


@runtime_checkable
class DatasetSyncProvider(Protocol):
    """Provides user-delegated Workfront polling operations (no event subscriptions)."""

    async def fetch_status_metadata(
        self,
        token: DelegatedToken,
        *,
        group_id: str | None = None,
    ) -> list[WorkfrontStatusMeta]:
        """Fetch dynamic tenant/group custom Workfront status definitions."""
        ...

    async def fetch_count(
        self,
        skill: SkillManifest,
        token: DelegatedToken,
    ) -> int:
        """Execute T1b /count sentinel query using the dataset's scope filter."""
        ...

    async def fetch_delta_page(
        self,
        skill: SkillManifest,
        token: DelegatedToken,
        *,
        since: datetime | None = None,
        first: int = 0,
        limit: int = 2000,
    ) -> DatasetPage:
        """Execute T1 hot delta page query ordered deterministically."""
        ...

    async def fetch_manifest_page(
        self,
        skill: SkillManifest,
        token: DelegatedToken,
        *,
        first: int = 0,
        limit: int = 2000,
    ) -> ManifestPage:
        """Execute T2 tombstone manifest scan (ID, lastUpdateDate, ID_Sort=asc)."""
        ...

    async def fetch_record_by_id(
        self,
        skill: SkillManifest,
        token: DelegatedToken,
        record_id: str,
    ) -> dict[str, Any] | None:
        """Fetch a single record by ID; return None or raise on 403/404 revocation."""
        ...
