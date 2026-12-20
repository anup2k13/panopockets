"""Tiered polling-only Workfront sync engine (T1 delta, T1b count, T2 tombstone, T3 sibling)."""

from __future__ import annotations

import asyncio
import logging
import random
import uuid
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from email.utils import parsedate_to_datetime
from enum import StrEnum
from typing import Any, Protocol, runtime_checkable

import httpx

from panopockets.common.models import (
    DatasetDiff,
    DatasetPage,
    DelegatedToken,
    DiffOperation,
    FreshnessStatus,
    ManifestEntry,
    ManifestPage,
    SkillManifest,
    SyncTier,
    WorkfrontRecord,
    WorkfrontStatusMeta,
)
from panopockets.daemon.sync.workfront_models import (
    WorkfrontMetadataAdapter,
    diff_projected_fields,
    normalize_workfront_record,
    parse_workfront_datetime,
)
from panopockets.ports.dataset_sync import DatasetSyncProvider

logger = logging.getLogger(__name__)


def _utc_now() -> datetime:
    return datetime.now(UTC)


def _ensure_utc(dt: datetime) -> datetime:
    return dt.replace(tzinfo=UTC) if dt.tzinfo is None else dt.astimezone(UTC)


def _iso_utc(dt: datetime) -> str:
    return _ensure_utc(dt).isoformat().replace("+00:00", "Z")


def parse_retry_after(header_value: str | None, *, now: datetime | None = None) -> float | None:
    """Parse HTTP Retry-After header (seconds or HTTP-date) into non-negative seconds."""
    if not header_value:
        return None
    stripped = header_value.strip()
    if not stripped:
        return None
    try:
        return max(0.0, float(stripped))
    except ValueError:
        pass
    try:
        target = parsedate_to_datetime(stripped)
        ref = _ensure_utc(now or _utc_now())
        return max(0.0, (_ensure_utc(target) - ref).total_seconds())
    except (TypeError, ValueError, OverflowError):
        return None


class UpstreamFreshnessState(StrEnum):
    """Explicit upstream freshness state surfaced to the UI Freshness Strip."""

    LIVE = "live"
    DEGRADED = "degraded"
    RATE_LIMITED = "rate_limited"
    STALE = "stale"
    OFFLINE = "offline"
    ERROR = "error"


class UpstreamSyncError(RuntimeError):
    """Error raised when an upstream Workfront request fails."""

    def __init__(
        self,
        message: str,
        *,
        status_code: int | None = None,
        retry_after_seconds: float | None = None,
    ) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.retry_after_seconds = retry_after_seconds


@dataclass(frozen=True)
class PollerConfig:
    """Tuning parameters for WorkfrontTieredPoller (PLAN.md Sections 5.3 & 7.2)."""

    global_concurrency: int = 1
    t1_interval_seconds: float = 60.0
    delta_overlap_seconds: float = 120.0
    jitter_ratio: float = 0.15
    t2_interval_seconds: float = 600.0
    t2_small_dataset_threshold: int = 500
    t2_small_dataset_interval_seconds: float = 60.0
    daily_reconcile_interval_seconds: float = 86400.0
    daily_reconcile_jitter_seconds: float = 3600.0
    page_limit: int = 2000
    max_pages_per_scan: int = 50
    base_backoff_seconds: float = 2.0
    max_backoff_seconds: float = 300.0
    request_timeout_seconds: float = 30.0
    stale_after_multiplier: float = 3.0


@dataclass
class SyncCursorState:
    """Per-dataset, per-principal independent polling cursor and freshness state."""

    dataset_id: str
    principal_id: str
    session_generation: int
    dataset_revision: int = 0
    server_cursor: datetime | None = None
    seen_at_cursor: dict[str, str] = field(default_factory=dict)
    last_verified_sync_at: datetime | None = None
    upstream_freshness_at: datetime | None = None
    upstream_freshness_state: UpstreamFreshnessState = UpstreamFreshnessState.STALE
    stale_reason: str | None = "never synced"
    last_tombstone_scan_at: datetime | None = None
    last_daily_reconcile_at: datetime | None = None
    next_t1_due_at: datetime | None = None
    next_t2_due_at: datetime | None = None
    next_daily_due_at: datetime | None = None
    rate_limited_until: datetime | None = None
    consecutive_errors: int = 0
    last_error: str | None = None
    last_known_count: int = 0

    def to_freshness_status(self, *, record_count: int | None = None) -> FreshnessStatus:
        count = self.last_known_count if record_count is None else record_count
        is_stale = self.upstream_freshness_state != UpstreamFreshnessState.LIVE
        return FreshnessStatus(
            dataset_id=self.dataset_id,
            last_verified_sync_at=self.last_verified_sync_at,
            upstream_freshness_at=self.upstream_freshness_at,
            last_tombstone_scan_at=self.last_tombstone_scan_at,
            last_error=self.last_error,
            record_count=max(0, count),
            is_stale=is_stale,
            rate_limited_until=self.rate_limited_until,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "dataset_id": self.dataset_id,
            "principal_id": self.principal_id,
            "session_generation": self.session_generation,
            "dataset_revision": self.dataset_revision,
            "server_cursor": _iso_utc(self.server_cursor) if self.server_cursor else None,
            "seen_at_cursor": dict(self.seen_at_cursor),
            "last_verified_sync_at": (
                _iso_utc(self.last_verified_sync_at) if self.last_verified_sync_at else None
            ),
            "upstream_freshness_at": (
                _iso_utc(self.upstream_freshness_at) if self.upstream_freshness_at else None
            ),
            "upstream_freshness_state": self.upstream_freshness_state.value,
            "stale_reason": self.stale_reason,
            "last_tombstone_scan_at": (
                _iso_utc(self.last_tombstone_scan_at) if self.last_tombstone_scan_at else None
            ),
            "last_daily_reconcile_at": (
                _iso_utc(self.last_daily_reconcile_at) if self.last_daily_reconcile_at else None
            ),
            "next_t1_due_at": _iso_utc(self.next_t1_due_at) if self.next_t1_due_at else None,
            "next_t2_due_at": _iso_utc(self.next_t2_due_at) if self.next_t2_due_at else None,
            "next_daily_due_at": (
                _iso_utc(self.next_daily_due_at) if self.next_daily_due_at else None
            ),
            "rate_limited_until": (
                _iso_utc(self.rate_limited_until) if self.rate_limited_until else None
            ),
            "consecutive_errors": self.consecutive_errors,
            "last_error": self.last_error,
            "last_known_count": self.last_known_count,
        }

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> SyncCursorState:
        state_val = raw.get("upstream_freshness_state", UpstreamFreshnessState.STALE.value)
        return cls(
            dataset_id=str(raw["dataset_id"]),
            principal_id=str(raw["principal_id"]),
            session_generation=int(raw.get("session_generation", 1)),
            dataset_revision=int(raw.get("dataset_revision", 0)),
            server_cursor=parse_workfront_datetime(raw.get("server_cursor")),
            seen_at_cursor={str(k): str(v) for k, v in raw.get("seen_at_cursor", {}).items()},
            last_verified_sync_at=parse_workfront_datetime(raw.get("last_verified_sync_at")),
            upstream_freshness_at=parse_workfront_datetime(raw.get("upstream_freshness_at")),
            upstream_freshness_state=UpstreamFreshnessState(state_val),
            stale_reason=raw.get("stale_reason"),
            last_tombstone_scan_at=parse_workfront_datetime(raw.get("last_tombstone_scan_at")),
            last_daily_reconcile_at=parse_workfront_datetime(raw.get("last_daily_reconcile_at")),
            next_t1_due_at=parse_workfront_datetime(raw.get("next_t1_due_at")),
            next_t2_due_at=parse_workfront_datetime(raw.get("next_t2_due_at")),
            next_daily_due_at=parse_workfront_datetime(raw.get("next_daily_due_at")),
            rate_limited_until=parse_workfront_datetime(raw.get("rate_limited_until")),
            consecutive_errors=int(raw.get("consecutive_errors", 0)),
            last_error=raw.get("last_error"),
            last_known_count=int(raw.get("last_known_count", 0)),
        )


@dataclass
class SyncCycleResult:
    """Outcome summary returned from a single T1/T2/T3/Daily sync execution."""

    dataset_id: str
    tier: SyncTier
    principal_id: str
    session_generation: int
    dataset_revision: int
    freshness: FreshnessStatus
    upstream_freshness_state: UpstreamFreshnessState
    stale_reason: str | None = None
    upserted: list[WorkfrontRecord] = field(default_factory=list)
    tombstoned_ids: list[str] = field(default_factory=list)
    diffs: list[DatasetDiff] = field(default_factory=list)
    t2_triggered_by_count_drop: bool = False
    t2_aborted_incomplete: bool = False
    dropped_stale_generation: bool = False
    skipped_coalesced: bool = False
    rate_limited_until: datetime | None = None
    error: str | None = None


@runtime_checkable
class DatasetStoreHook(Protocol):
    """Minimal persistence adapter decoupling sync engine from storage implementation."""

    async def list_local_records(
        self,
        principal_id: str,
        dataset_id: str,
    ) -> dict[str, WorkfrontRecord]:
        """Return currently persisted records keyed by record_id for (principal, dataset)."""
        ...

    async def apply_sync_changes(
        self,
        *,
        principal_id: str,
        session_generation: int,
        dataset_id: str,
        upserts: Sequence[WorkfrontRecord],
        tombstones: Sequence[str],
        diffs: Sequence[DatasetDiff],
        cursor_state: dict[str, Any],
    ) -> None:
        """Atomically persist upserts, tombstone purges, diffs, and cursor state."""
        ...

    async def load_cursor_state(
        self,
        principal_id: str,
        dataset_id: str,
    ) -> dict[str, Any] | None:
        """Load persisted cursor state dict if present."""
        ...


class InMemoryDatasetStore:
    """Lightweight in-memory DatasetStoreHook for unit tests and headless runs."""

    def __init__(self) -> None:
        self.records: dict[tuple[str, str], dict[str, WorkfrontRecord]] = {}
        self.diffs: list[DatasetDiff] = []
        self.cursors: dict[tuple[str, str], dict[str, Any]] = {}

    async def list_local_records(
        self,
        principal_id: str,
        dataset_id: str,
    ) -> dict[str, WorkfrontRecord]:
        return dict(self.records.get((principal_id, dataset_id), {}))

    async def apply_sync_changes(
        self,
        *,
        principal_id: str,
        session_generation: int,
        dataset_id: str,
        upserts: Sequence[WorkfrontRecord],
        tombstones: Sequence[str],
        diffs: Sequence[DatasetDiff],
        cursor_state: dict[str, Any],
    ) -> None:
        bucket = self.records.setdefault((principal_id, dataset_id), {})
        for record in upserts:
            bucket[record.record_id] = record
        for record_id in tombstones:
            bucket.pop(record_id, None)
        self.diffs.extend(diffs)
        self.cursors[(principal_id, dataset_id)] = dict(cursor_state)

    async def load_cursor_state(
        self,
        principal_id: str,
        dataset_id: str,
    ) -> dict[str, Any] | None:
        raw = self.cursors.get((principal_id, dataset_id))
        return dict(raw) if raw is not None else None


class HttpWorkfrontSyncProvider:
    """HTTP adapter implementing DatasetSyncProvider against Workfront REST / sandbox API."""

    def __init__(
        self,
        client: httpx.AsyncClient,
        *,
        base_url: str,
        status_endpoint: str = "/attask/api/v19.0/stat/search",
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        self._client = client
        self._base_url = base_url.rstrip("/")
        self._status_endpoint = status_endpoint
        self._clock = clock or _utc_now

    def _headers(self, token: DelegatedToken) -> dict[str, str]:
        return {
            "Authorization": f"{token.token_type} {token.access_token}",
            "Accept": "application/json",
        }

    def _count_endpoint(self, skill: SkillManifest) -> str:
        if skill.endpoint.endswith("/search"):
            return f"{skill.endpoint[:-len('/search')]}/count"
        return f"{skill.endpoint.rstrip('/')}/count"

    def _item_endpoint(self, skill: SkillManifest, record_id: str) -> str:
        base = (
            skill.endpoint[: -len("/search")]
            if skill.endpoint.endswith("/search")
            else skill.endpoint.rstrip("/")
        )
        return f"{base}/{record_id}"

    def _meta_dict(self, body: Any) -> dict[str, Any]:
        if isinstance(body, dict) and isinstance(body.get("meta"), dict):
            return body["meta"]
        return {}

    def _extract_paging_meta(
        self,
        body: Any,
        rows: Sequence[Any],
        *,
        first: int,
        limit: int,
    ) -> tuple[bool, int | None, int | None]:
        meta = self._meta_dict(body)
        top = body if isinstance(body, dict) else {}

        def _pick(snake: str, camel: str) -> Any:
            for source, key in ((meta, snake), (meta, camel), (top, snake), (top, camel)):
                if key in source and source[key] is not None:
                    return source[key]
            return None

        raw_has_more = _pick("has_more", "hasMore")
        has_more = bool(raw_has_more) if raw_has_more is not None else len(rows) >= limit

        raw_next_first = _pick("next_first", "nextFirst")
        next_first = (
            int(raw_next_first)
            if raw_next_first is not None
            else (first + len(rows) if has_more else None)
        )

        raw_total = _pick("total_count", "totalCount")
        total_count = int(raw_total) if raw_total is not None else None
        return has_more, next_first, total_count

    def _server_ts(self, response: httpx.Response, body: Any) -> datetime | None:
        meta = self._meta_dict(body)
        top = body if isinstance(body, dict) else {}
        for candidate in (
            meta.get("server_timestamp"),
            meta.get("serverTimestamp"),
            top.get("server_timestamp"),
            top.get("serverTimestamp"),
            response.headers.get("X-Workfront-Server-Time"),
        ):
            if candidate:
                parsed = parse_workfront_datetime(candidate)
                if parsed is not None:
                    return parsed
        date_hdr = response.headers.get("Date")
        if date_hdr:
            try:
                return _ensure_utc(parsedate_to_datetime(date_hdr))
            except (TypeError, ValueError, OverflowError):
                return None
        return None

    async def fetch_status_metadata(
        self,
        token: DelegatedToken,
        *,
        group_id: str | None = None,
    ) -> list[WorkfrontStatusMeta]:
        params: dict[str, Any] = {}
        if group_id:
            params["groupID"] = group_id
        resp = await self._client.get(
            f"{self._base_url}{self._status_endpoint}",
            params=params,
            headers=self._headers(token),
        )
        if resp.status_code >= 400:
            raise UpstreamSyncError(
                f"Failed to fetch Workfront status metadata: HTTP {resp.status_code}",
                status_code=resp.status_code,
                retry_after_seconds=parse_retry_after(
                    resp.headers.get("Retry-After"), now=self._clock()
                ),
            )
        payload = resp.json()
        rows = payload.get("data", payload) if isinstance(payload, dict) else payload
        results: list[WorkfrontStatusMeta] = []
        for item in rows:
            code = str(item.get("value") or item.get("code") or "").upper()
            if not code:
                continue
            results.append(
                WorkfrontStatusMeta(
                    code=code,
                    label=str(item.get("label") or code.title()),
                    equates_with=str(item.get("equatesWith") or item.get("equates_with") or code).upper(),
                    color_token=str(item.get("colorToken") or item.get("color_token") or "neutral"),
                    group_id=str(item["groupID"]) if item.get("groupID") else group_id,
                )
            )
        return results

    async def fetch_count(
        self,
        skill: SkillManifest,
        token: DelegatedToken,
    ) -> int:
        resp = await self._client.get(
            f"{self._base_url}{self._count_endpoint(skill)}",
            headers=self._headers(token),
        )
        if resp.status_code in (429, 503):
            raise UpstreamSyncError(
                f"Workfront /count throttled: HTTP {resp.status_code}",
                status_code=resp.status_code,
                retry_after_seconds=parse_retry_after(
                    resp.headers.get("Retry-After"), now=self._clock()
                ),
            )
        if resp.status_code >= 400:
            raise UpstreamSyncError(
                f"Workfront /count failed: HTTP {resp.status_code}",
                status_code=resp.status_code,
            )
        payload = resp.json()
        data = payload.get("data", payload) if isinstance(payload, dict) else payload
        if isinstance(data, dict) and "count" in data:
            return int(data["count"])
        if isinstance(data, int):
            return data
        raise UpstreamSyncError("Malformed Workfront /count response payload")

    async def fetch_delta_page(
        self,
        skill: SkillManifest,
        token: DelegatedToken,
        *,
        since: datetime | None = None,
        first: int = 0,
        limit: int = 2000,
    ) -> DatasetPage:
        all_fields = list(dict.fromkeys([*skill.fields, *skill.custom_de_fields]))
        params: dict[str, Any] = {
            "fields": ",".join(all_fields),
            "$$LIMIT": str(limit),
            "$$FIRST": str(first),
            "ID_Sort": "asc",
        }
        if since is not None:
            params["lastUpdateDate"] = _iso_utc(since)
            params["lastUpdateDate_Mod"] = "gte"

        resp = await self._client.get(
            f"{self._base_url}{skill.endpoint}",
            params=params,
            headers=self._headers(token),
        )
        if resp.status_code in (429, 503):
            return DatasetPage(
                records=(),
                has_more=False,
                server_timestamp=self._server_ts(resp, None),
                status_code=resp.status_code,
                retry_after_seconds=parse_retry_after(
                    resp.headers.get("Retry-After"), now=self._clock()
                ),
            )
        if resp.status_code >= 400:
            return DatasetPage(
                records=(),
                has_more=False,
                server_timestamp=self._server_ts(resp, None),
                status_code=resp.status_code,
            )
        body = resp.json()
        rows = body.get("data", []) if isinstance(body, dict) else body
        has_more, next_first, total_count = self._extract_paging_meta(
            body, rows, first=first, limit=limit
        )
        return DatasetPage(
            records=tuple(rows),
            total_count=total_count,
            has_more=has_more,
            next_first=next_first,
            server_timestamp=self._server_ts(resp, body),
            status_code=resp.status_code,
        )

    async def fetch_manifest_page(
        self,
        skill: SkillManifest,
        token: DelegatedToken,
        *,
        first: int = 0,
        limit: int = 2000,
    ) -> ManifestPage:
        params: dict[str, Any] = {
            "fields": "ID,lastUpdateDate",
            "ID_Sort": "asc",
            "$$LIMIT": str(limit),
            "$$FIRST": str(first),
        }
        resp = await self._client.get(
            f"{self._base_url}{skill.endpoint}",
            params=params,
            headers=self._headers(token),
        )
        if resp.status_code >= 400:
            return ManifestPage(
                entries=(),
                has_more=False,
                server_timestamp=self._server_ts(resp, None),
                status_code=resp.status_code,
            )
        body = resp.json()
        rows = body.get("data", []) if isinstance(body, dict) else body
        entries: list[ManifestEntry] = []
        for row in rows:
            rid = str(row.get("ID") or "").strip()
            ts = parse_workfront_datetime(row.get("lastUpdateDate")) or datetime.fromtimestamp(
                0, tz=UTC
            )
            if not rid:
                return ManifestPage(entries=(), has_more=False, status_code=502)
            entries.append(ManifestEntry(record_id=rid, last_update_date=ts))
        has_more, next_first, _total_count = self._extract_paging_meta(
            body, rows, first=first, limit=limit
        )
        return ManifestPage(
            entries=tuple(entries),
            has_more=has_more,
            next_first=next_first,
            server_timestamp=self._server_ts(resp, body),
            status_code=resp.status_code,
        )

    async def fetch_record_by_id(
        self,
        skill: SkillManifest,
        token: DelegatedToken,
        record_id: str,
    ) -> dict[str, Any] | None:
        all_fields = list(dict.fromkeys([*skill.fields, *skill.custom_de_fields]))
        resp = await self._client.get(
            f"{self._base_url}{self._item_endpoint(skill, record_id)}",
            params={"fields": ",".join(all_fields)},
            headers=self._headers(token),
        )
        if resp.status_code in (403, 404):
            return None
        if resp.status_code >= 400:
            raise UpstreamSyncError(
                f"Workfront record fetch failed for {record_id}: HTTP {resp.status_code}",
                status_code=resp.status_code,
                retry_after_seconds=parse_retry_after(
                    resp.headers.get("Retry-After"), now=self._clock()
                ),
            )
        body = resp.json()
        data = body.get("data", body) if isinstance(body, dict) else body
        return dict(data) if isinstance(data, dict) else None


def _topological_skill_order(skills: Sequence[SkillManifest]) -> list[SkillManifest]:
    """Sort sibling skills respecting declared dependencies (cycle-safe fallback)."""
    by_id = {s.dataset_id: s for s in skills}
    visited: set[str] = set()
    visiting: set[str] = set()
    ordered: list[SkillManifest] = []

    def visit(dataset_id: str) -> None:
        if dataset_id in visited or dataset_id in visiting:
            return
        skill = by_id.get(dataset_id)
        if skill is None:
            return
        visiting.add(dataset_id)
        for dep in skill.dependencies:
            visit(dep)
        visiting.remove(dataset_id)
        visited.add(dataset_id)
        ordered.append(skill)

    for skill in skills:
        visit(skill.dataset_id)
    return ordered


class WorkfrontTieredPoller:
    """Lane-2 coalescing tiered Workfront sync engine (no Event Subscriptions)."""

    def __init__(
        self,
        provider: DatasetSyncProvider,
        store: DatasetStoreHook,
        *,
        metadata: WorkfrontMetadataAdapter | None = None,
        config: PollerConfig | None = None,
        clock: Callable[[], datetime] | None = None,
        rng: random.Random | None = None,
        sleep_fn: Callable[[float], Awaitable[None]] = asyncio.sleep,
        generation_provider: Callable[[], tuple[str, int]] | None = None,
        on_diffs: Callable[[Sequence[DatasetDiff]], Awaitable[None]] | None = None,
    ) -> None:
        self._provider = provider
        self._store = store
        self.metadata = metadata or WorkfrontMetadataAdapter()
        self.config = config or PollerConfig()
        self._clock = clock or _utc_now
        self._rng = rng or random.Random()
        self._sleep = sleep_fn
        self._generation_provider = generation_provider
        self._on_diffs = on_diffs

        self._global_sem = asyncio.Semaphore(max(1, self.config.global_concurrency))
        self._dataset_locks: dict[str, asyncio.Lock] = {}
        self._in_flight: set[str] = set()
        self._cursors: dict[tuple[str, str], SyncCursorState] = {}

        self._active_principal_id: str | None = None
        self._active_generation: int = 1
        self._paused: bool = False
        self._pause_reason: str | None = None

    def set_active_session(self, principal_id: str, session_generation: int) -> None:
        """Bind active (principal_id, session_generation); older in-flight polls drop cleanly."""
        self._active_principal_id = principal_id
        self._active_generation = session_generation

    def invalidate_session(self) -> int:
        """Increment session_generation so any in-flight poll results are dropped."""
        self._active_generation += 1
        self._active_principal_id = None
        return self._active_generation

    def pause(self, reason: str = "paused") -> None:
        """Pause background polling (e.g., laptop sleep, screen lock, battery saver)."""
        self._paused = True
        self._pause_reason = reason
        for cursor in self._cursors.values():
            cursor.upstream_freshness_state = UpstreamFreshnessState.OFFLINE
            cursor.stale_reason = reason

    def resume(self) -> None:
        """Resume background polling after pause."""
        self._paused = False
        self._pause_reason = None

    @property
    def is_paused(self) -> bool:
        return self._paused

    def _is_generation_current(self, principal_id: str, session_generation: int) -> bool:
        if self._generation_provider is not None:
            cur_principal, cur_gen = self._generation_provider()
            return cur_principal == principal_id and cur_gen == session_generation
        if self._active_principal_id is None:
            return False
        return (
            self._active_principal_id == principal_id
            and self._active_generation == session_generation
        )

    def _dataset_lock(self, dataset_id: str) -> asyncio.Lock:
        lock = self._dataset_locks.get(dataset_id)
        if lock is None:
            lock = asyncio.Lock()
            self._dataset_locks[dataset_id] = lock
        return lock

    async def _get_cursor(
        self,
        principal_id: str,
        dataset_id: str,
        session_generation: int,
    ) -> SyncCursorState:
        key = (principal_id, dataset_id)
        existing = self._cursors.get(key)
        if existing is not None:
            existing.session_generation = session_generation
            return existing
        stored = await self._store.load_cursor_state(principal_id, dataset_id)
        if stored is not None:
            cursor = SyncCursorState.from_dict(stored)
            cursor.session_generation = session_generation
        else:
            cursor = SyncCursorState(
                dataset_id=dataset_id,
                principal_id=principal_id,
                session_generation=session_generation,
            )
        self._cursors[key] = cursor
        return cursor

    def get_freshness(self, principal_id: str, dataset_id: str) -> FreshnessStatus:
        """Return latest dual freshness status for UI Freshness Strip."""
        cursor = self._cursors.get((principal_id, dataset_id))
        if cursor is None:
            return FreshnessStatus(dataset_id=dataset_id, is_stale=True)
        return cursor.to_freshness_status()

    def _jittered_interval(self, base_seconds: float) -> float:
        delta = base_seconds * self.config.jitter_ratio
        return max(1.0, base_seconds + self._rng.uniform(-delta, delta))

    def _t2_interval_for_count(self, skill: SkillManifest, record_count: int) -> float:
        if record_count <= self.config.t2_small_dataset_threshold:
            return min(
                float(skill.tombstone_interval_seconds),
                self.config.t2_small_dataset_interval_seconds,
            )
        return float(skill.tombstone_interval_seconds)

    def _apply_backoff(
        self,
        cursor: SyncCursorState,
        *,
        now: datetime,
        status_code: int | None,
        retry_after_seconds: float | None,
        error_message: str,
    ) -> datetime:
        cursor.consecutive_errors += 1
        if retry_after_seconds is not None:
            wait_seconds = min(self.config.max_backoff_seconds, max(0.0, retry_after_seconds))
        else:
            wait_seconds = min(
                self.config.max_backoff_seconds,
                self.config.base_backoff_seconds * (2 ** (cursor.consecutive_errors - 1)),
            )
        until = now + timedelta(seconds=wait_seconds)
        cursor.last_error = error_message
        cursor.next_t1_due_at = until
        if status_code in (429, 503):
            cursor.rate_limited_until = until
            cursor.upstream_freshness_state = UpstreamFreshnessState.RATE_LIMITED
            cursor.stale_reason = f"throttled (HTTP {status_code})"
        else:
            cursor.upstream_freshness_state = UpstreamFreshnessState.ERROR
            cursor.stale_reason = error_message
        return until

    async def _run_manifest_scan(
        self,
        skill: SkillManifest,
        token: DelegatedToken,
        *,
        local_records: dict[str, WorkfrontRecord],
        expected_server_count: int | None,
        principal_id: str,
        session_generation: int,
    ) -> tuple[list[str] | None, bool, datetime | None, str | None]:
        """Execute full paginated T2 tombstone manifest scan.

        CRITICAL SAFETY INVARIANT:
        Returns (None, True, ...) if ANY page fails, times out, returns non-200,
        loops, exceeds max_pages_per_scan, violates ID_Sort=asc ordering, or looks
        inconsistently truncated. Callers MUST emit ZERO tombstones when aborted=True.
        """
        seen_ids: set[str] = set()
        first = 0
        limit = min(self.config.page_limit, skill.max_page_size)
        prev_id: str | None = None
        max_server_ts: datetime | None = None

        for _page_idx in range(self.config.max_pages_per_scan):
            if not self._is_generation_current(principal_id, session_generation):
                return None, True, max_server_ts, "stale session generation"

            try:
                async with self._global_sem:
                    page = await asyncio.wait_for(
                        self._provider.fetch_manifest_page(
                            skill, token, first=first, limit=limit
                        ),
                        timeout=self.config.request_timeout_seconds,
                    )
            except Exception as exc:
                logger.warning("T2 manifest aborted for %s: %s", skill.dataset_id, exc)
                return None, True, max_server_ts, f"manifest exception: {exc}"

            if page.status_code != 200:
                logger.warning(
                    "T2 manifest aborted for %s: HTTP %s", skill.dataset_id, page.status_code
                )
                return None, True, max_server_ts, f"manifest HTTP {page.status_code}"

            if page.server_timestamp is not None:
                ts = _ensure_utc(page.server_timestamp)
                max_server_ts = ts if max_server_ts is None or ts > max_server_ts else max_server_ts

            for entry in page.entries:
                if prev_id is not None and entry.record_id < prev_id:
                    return None, True, max_server_ts, "manifest violated ID_Sort=asc ordering"
                prev_id = entry.record_id
                seen_ids.add(entry.record_id)
                ets = _ensure_utc(entry.last_update_date)
                max_server_ts = ets if max_server_ts is None or ets > max_server_ts else max_server_ts

            if not page.has_more:
                if expected_server_count is not None and expected_server_count > 0 and not seen_ids:
                    return None, True, max_server_ts, "manifest returned empty despite server_count > 0"
                tombstones = sorted(set(local_records.keys()) - seen_ids)
                return tombstones, False, max_server_ts, None

            next_first = page.next_first if page.next_first is not None else first + len(page.entries)
            if next_first <= first:
                return None, True, max_server_ts, "manifest pagination cursor did not advance"
            first = next_first

        return None, True, max_server_ts, "manifest exceeded max_pages_per_scan (truncated)"

    def _build_tombstone_diff(
        self,
        record: WorkfrontRecord,
        *,
        dataset_revision: int,
        detected_at: datetime,
        server_timestamp: datetime | None,
        sync_tier: SyncTier,
        reason: str,
    ) -> DatasetDiff:
        return DatasetDiff(
            diff_id=f"diff-{uuid.uuid4().hex[:12]}",
            dataset_id=record.dataset_id,
            entity_type=record.entity_type,
            record_id=record.record_id,
            principal_id=record.principal_id,
            operation=DiffOperation.TOMBSTONE,
            sync_tier=sync_tier,
            previous_hash=record.projected_hash,
            new_hash=None,
            changed_fields=(),
            detected_at=detected_at,
            server_timestamp=server_timestamp,
            dataset_revision=dataset_revision,
            summary=reason,
        )

    async def sync_dataset(
        self,
        skill: SkillManifest,
        token: DelegatedToken,
        *,
        principal_id: str,
        session_generation: int,
        force_full: bool = False,
        force_t2: bool = False,
        coalesce: bool = True,
        tier_label: SyncTier | None = None,
    ) -> SyncCycleResult:
        """Run T1 hot delta (+ T1b count sentinel + conditional/forced T2 tombstone manifest)."""
        if token.principal_opaque_id != principal_id:
            raise PermissionError(
                f"Delegated token principal {token.principal_opaque_id!r} "
                f"does not match target partition {principal_id!r}"
            )
        if self._active_principal_id is None and self._generation_provider is None:
            self.set_active_session(principal_id, session_generation)

        cursor_snapshot = await self._get_cursor(principal_id, skill.dataset_id, session_generation)
        if not self._is_generation_current(principal_id, session_generation):
            return SyncCycleResult(
                dataset_id=skill.dataset_id,
                tier=tier_label or skill.sync_tier,
                principal_id=principal_id,
                session_generation=session_generation,
                dataset_revision=cursor_snapshot.dataset_revision,
                freshness=cursor_snapshot.to_freshness_status(),
                upstream_freshness_state=cursor_snapshot.upstream_freshness_state,
                stale_reason="stale session generation",
                dropped_stale_generation=True,
            )

        if coalesce and skill.dataset_id in self._in_flight:
            return SyncCycleResult(
                dataset_id=skill.dataset_id,
                tier=tier_label or skill.sync_tier,
                principal_id=principal_id,
                session_generation=session_generation,
                dataset_revision=cursor_snapshot.dataset_revision,
                freshness=cursor_snapshot.to_freshness_status(),
                upstream_freshness_state=cursor_snapshot.upstream_freshness_state,
                stale_reason=cursor_snapshot.stale_reason,
                skipped_coalesced=True,
            )

        lock = self._dataset_lock(skill.dataset_id)
        async with lock:
            if coalesce and skill.dataset_id in self._in_flight:
                return SyncCycleResult(
                    dataset_id=skill.dataset_id,
                    tier=tier_label or skill.sync_tier,
                    principal_id=principal_id,
                    session_generation=session_generation,
                    dataset_revision=cursor_snapshot.dataset_revision,
                    freshness=cursor_snapshot.to_freshness_status(),
                    upstream_freshness_state=cursor_snapshot.upstream_freshness_state,
                    skipped_coalesced=True,
                )
            self._in_flight.add(skill.dataset_id)
            try:
                return await self._sync_dataset_locked(
                    skill,
                    token,
                    principal_id=principal_id,
                    session_generation=session_generation,
                    force_full=force_full,
                    force_t2=force_t2,
                    tier_label=tier_label or skill.sync_tier,
                )
            finally:
                self._in_flight.discard(skill.dataset_id)

    async def _sync_dataset_locked(
        self,
        skill: SkillManifest,
        token: DelegatedToken,
        *,
        principal_id: str,
        session_generation: int,
        force_full: bool,
        force_t2: bool,
        tier_label: SyncTier,
    ) -> SyncCycleResult:
        now = _ensure_utc(self._clock())
        cursor = await self._get_cursor(principal_id, skill.dataset_id, session_generation)
        local_records = await self._store.list_local_records(principal_id, skill.dataset_id)

        # Ensure dynamic org status metadata is warm (best effort; non-fatal if mock omits).
        if not self.metadata.is_fresh():
            try:
                async with self._global_sem:
                    await self.metadata.refresh(self._provider, token)
            except Exception as exc:
                logger.debug("Status metadata refresh skipped: %s", exc)

        if not self._is_generation_current(principal_id, session_generation):
            return SyncCycleResult(
                dataset_id=skill.dataset_id,
                tier=tier_label,
                principal_id=principal_id,
                session_generation=session_generation,
                dataset_revision=cursor.dataset_revision,
                freshness=cursor.to_freshness_status(record_count=len(local_records)),
                upstream_freshness_state=cursor.upstream_freshness_state,
                dropped_stale_generation=True,
            )

        # Honor active rate-limit backoff window before hitting upstream again.
        if cursor.rate_limited_until is not None and now < cursor.rate_limited_until:
            return SyncCycleResult(
                dataset_id=skill.dataset_id,
                tier=tier_label,
                principal_id=principal_id,
                session_generation=session_generation,
                dataset_revision=cursor.dataset_revision,
                freshness=cursor.to_freshness_status(record_count=len(local_records)),
                upstream_freshness_state=UpstreamFreshnessState.RATE_LIMITED,
                stale_reason=cursor.stale_reason,
                rate_limited_until=cursor.rate_limited_until,
            )

        # 1. T1 Hot Delta with 120s server-cursor overlap.
        since: datetime | None = None
        if not force_full and cursor.server_cursor is not None:
            since = cursor.server_cursor - timedelta(seconds=self.config.delta_overlap_seconds)

        first = 0
        limit = min(self.config.page_limit, skill.max_page_size)
        fetched_records: list[WorkfrontRecord] = []
        max_server_ts: datetime | None = cursor.server_cursor
        dedupe_seen: set[tuple[str, str]] = set()
        new_seen_at_max: dict[str, str] = {}

        for _page_idx in range(self.config.max_pages_per_scan):
            try:
                async with self._global_sem:
                    page = await asyncio.wait_for(
                        self._provider.fetch_delta_page(
                            skill, token, since=since, first=first, limit=limit
                        ),
                        timeout=self.config.request_timeout_seconds,
                    )
            except Exception as exc:
                self._apply_backoff(
                    cursor,
                    now=now,
                    status_code=getattr(exc, "status_code", None),
                    retry_after_seconds=getattr(exc, "retry_after_seconds", None),
                    error_message=str(exc),
                )
                return SyncCycleResult(
                    dataset_id=skill.dataset_id,
                    tier=tier_label,
                    principal_id=principal_id,
                    session_generation=session_generation,
                    dataset_revision=cursor.dataset_revision,
                    freshness=cursor.to_freshness_status(record_count=len(local_records)),
                    upstream_freshness_state=cursor.upstream_freshness_state,
                    stale_reason=cursor.stale_reason,
                    rate_limited_until=cursor.rate_limited_until,
                    error=str(exc),
                )

            if not self._is_generation_current(principal_id, session_generation):
                return SyncCycleResult(
                    dataset_id=skill.dataset_id,
                    tier=tier_label,
                    principal_id=principal_id,
                    session_generation=session_generation,
                    dataset_revision=cursor.dataset_revision,
                    freshness=cursor.to_freshness_status(record_count=len(local_records)),
                    upstream_freshness_state=cursor.upstream_freshness_state,
                    dropped_stale_generation=True,
                )

            if page.status_code != 200:
                until = self._apply_backoff(
                    cursor,
                    now=now,
                    status_code=page.status_code,
                    retry_after_seconds=page.retry_after_seconds,
                    error_message=f"delta HTTP {page.status_code}",
                )
                return SyncCycleResult(
                    dataset_id=skill.dataset_id,
                    tier=tier_label,
                    principal_id=principal_id,
                    session_generation=session_generation,
                    dataset_revision=cursor.dataset_revision,
                    freshness=cursor.to_freshness_status(record_count=len(local_records)),
                    upstream_freshness_state=cursor.upstream_freshness_state,
                    stale_reason=cursor.stale_reason,
                    rate_limited_until=until if page.status_code in (429, 503) else None,
                    error=cursor.last_error,
                )

            if page.server_timestamp is not None:
                pts = _ensure_utc(page.server_timestamp)
                max_server_ts = pts if max_server_ts is None or pts > max_server_ts else max_server_ts

            for raw in page.records:
                record = normalize_workfront_record(
                    raw,
                    skill,
                    principal_id=principal_id,
                    metadata=self.metadata,
                )
                iso_ts = _iso_utc(record.last_update_date)
                dedupe_key = (record.record_id, iso_ts)
                if dedupe_key in dedupe_seen:
                    # Wait: still allow projected_hash check below if different payload appeared?
                    # (Same ID + same exact timestamp inside overlapping pages is deduped.)
                    continue
                dedupe_seen.add(dedupe_key)
                fetched_records.append(record)
                if max_server_ts is None or record.last_update_date > max_server_ts:
                    max_server_ts = record.last_update_date
                    new_seen_at_max = {record.record_id: iso_ts}
                elif record.last_update_date == max_server_ts:
                    new_seen_at_max[record.record_id] = iso_ts

            if not page.has_more:
                break
            next_first = page.next_first if page.next_first is not None else first + len(page.records)
            if next_first <= first:
                break
            first = next_first
        else:
            # Truncated delta scan — never advance cursor on incomplete response.
            self._apply_backoff(
                cursor,
                now=now,
                status_code=None,
                retry_after_seconds=None,
                error_message="delta scan exceeded max_pages_per_scan",
            )
            return SyncCycleResult(
                dataset_id=skill.dataset_id,
                tier=tier_label,
                principal_id=principal_id,
                session_generation=session_generation,
                dataset_revision=cursor.dataset_revision,
                freshness=cursor.to_freshness_status(record_count=len(local_records)),
                upstream_freshness_state=cursor.upstream_freshness_state,
                stale_reason=cursor.stale_reason,
                error=cursor.last_error,
            )

        # Compute upserts & diffs using projected_hash as ground truth (T3 invariant!).
        upserts: list[WorkfrontRecord] = []
        diffs: list[DatasetDiff] = []
        next_revision = cursor.dataset_revision + 1
        simulated_local = dict(local_records)
        changed_any = False

        for record in fetched_records:
            prev = simulated_local.get(record.record_id)
            if prev is None:
                upserts.append(record)
                simulated_local[record.record_id] = record
                diffs.append(
                    DatasetDiff(
                        diff_id=f"diff-{uuid.uuid4().hex[:12]}",
                        dataset_id=skill.dataset_id,
                        entity_type=skill.entity_type,
                        record_id=record.record_id,
                        principal_id=principal_id,
                        operation=DiffOperation.CREATED,
                        sync_tier=tier_label,
                        previous_hash=None,
                        new_hash=record.projected_hash,
                        changed_fields=tuple(sorted(record.raw_projected.keys())),
                        detected_at=now,
                        server_timestamp=record.last_update_date,
                        dataset_revision=next_revision,
                        summary=f"Created {record.entity_type.value} {record.name}",
                    )
                )
                changed_any = True
            elif prev.projected_hash != record.projected_hash:
                changed_fields = diff_projected_fields(prev.raw_projected, record.raw_projected)
                upserts.append(record)
                simulated_local[record.record_id] = record
                diffs.append(
                    DatasetDiff(
                        diff_id=f"diff-{uuid.uuid4().hex[:12]}",
                        dataset_id=skill.dataset_id,
                        entity_type=skill.entity_type,
                        record_id=record.record_id,
                        principal_id=principal_id,
                        operation=DiffOperation.UPDATED,
                        sync_tier=tier_label,
                        previous_hash=prev.projected_hash,
                        new_hash=record.projected_hash,
                        changed_fields=changed_fields,
                        detected_at=now,
                        server_timestamp=record.last_update_date,
                        dataset_revision=next_revision,
                        summary=(
                            f"Updated {record.entity_type.value} {record.name} "
                            f"({', '.join(changed_fields[:4])})"
                        ),
                    )
                )
                changed_any = True

        # 2. T1b Count Sentinel.
        server_count: int | None = None
        t2_triggered_by_count_drop = False
        try:
            async with self._global_sem:
                server_count = await asyncio.wait_for(
                    self._provider.fetch_count(skill, token),
                    timeout=self.config.request_timeout_seconds,
                )
        except Exception as exc:
            logger.debug("T1b /count failed for %s: %s", skill.dataset_id, exc)

        if server_count is not None and server_count != len(simulated_local):
            t2_triggered_by_count_drop = True

        # 3. T2 Tombstone Manifest trigger evaluation.
        t2_interval = self._t2_interval_for_count(skill, len(simulated_local))
        t2_due = (
            force_t2
            or force_full
            or t2_triggered_by_count_drop
            or cursor.next_t2_due_at is None
            or now >= cursor.next_t2_due_at
        )

        tombstones: list[str] = []
        t2_aborted_incomplete = False
        t2_abort_reason: str | None = None

        if t2_due:
            manifest_tombstones, aborted, manifest_ts, abort_reason = await self._run_manifest_scan(
                skill,
                token,
                local_records=simulated_local,
                expected_server_count=server_count,
                principal_id=principal_id,
                session_generation=session_generation,
            )
            if aborted:
                t2_aborted_incomplete = True
                t2_abort_reason = abort_reason
            elif manifest_tombstones is not None:
                if manifest_ts is not None:
                    max_server_ts = (
                        manifest_ts
                        if max_server_ts is None or manifest_ts > max_server_ts
                        else max_server_ts
                    )
                for missing_id in manifest_tombstones:
                    prev_rec = simulated_local.pop(missing_id)
                    tombstones.append(missing_id)
                    diffs.append(
                        self._build_tombstone_diff(
                            prev_rec,
                            dataset_revision=next_revision,
                            detected_at=now,
                            server_timestamp=manifest_ts,
                            sync_tier=SyncTier.T2_TOMBSTONE,
                            reason="Removed during T2 tombstone manifest scan",
                        )
                    )
                    changed_any = True
                cursor.last_tombstone_scan_at = now
                cursor.next_t2_due_at = now + timedelta(seconds=t2_interval)

        # Final session_generation check immediately BEFORE committing anything to storage!
        if not self._is_generation_current(principal_id, session_generation):
            return SyncCycleResult(
                dataset_id=skill.dataset_id,
                tier=tier_label,
                principal_id=principal_id,
                session_generation=session_generation,
                dataset_revision=cursor.dataset_revision,
                freshness=cursor.to_freshness_status(record_count=len(local_records)),
                upstream_freshness_state=cursor.upstream_freshness_state,
                dropped_stale_generation=True,
            )

        if changed_any:
            cursor.dataset_revision = next_revision

        # Advance server_cursor ONLY from server timestamps seen.
        if max_server_ts is not None:
            if cursor.server_cursor is None or max_server_ts > cursor.server_cursor:
                cursor.server_cursor = max_server_ts
                cursor.seen_at_cursor = new_seen_at_max
            elif max_server_ts == cursor.server_cursor:
                cursor.seen_at_cursor.update(new_seen_at_max)

        cursor.last_verified_sync_at = now
        cursor.upstream_freshness_at = cursor.server_cursor
        cursor.last_known_count = len(simulated_local)
        cursor.rate_limited_until = None
        cursor.consecutive_errors = 0
        cursor.last_error = t2_abort_reason if t2_aborted_incomplete else None
        cursor.next_t1_due_at = now + timedelta(
            seconds=self._jittered_interval(float(skill.poll_interval_seconds))
        )
        if force_full or tier_label == SyncTier.DAILY_RECONCILE:
            cursor.last_daily_reconcile_at = now
            cursor.next_daily_due_at = now + timedelta(
                seconds=self.config.daily_reconcile_interval_seconds
                + self._rng.uniform(0.0, self.config.daily_reconcile_jitter_seconds)
            )
        elif cursor.next_daily_due_at is None:
            cursor.next_daily_due_at = now + timedelta(
                seconds=self.config.daily_reconcile_interval_seconds
                + self._rng.uniform(0.0, self.config.daily_reconcile_jitter_seconds)
            )

        if t2_aborted_incomplete:
            cursor.upstream_freshness_state = UpstreamFreshnessState.DEGRADED
            cursor.stale_reason = f"tombstone scan incomplete: {t2_abort_reason}"
        else:
            cursor.upstream_freshness_state = UpstreamFreshnessState.LIVE
            cursor.stale_reason = None

        await self._store.apply_sync_changes(
            principal_id=principal_id,
            session_generation=session_generation,
            dataset_id=skill.dataset_id,
            upserts=upserts,
            tombstones=tombstones,
            diffs=diffs,
            cursor_state=cursor.to_dict(),
        )

        if diffs and self._on_diffs is not None:
            await self._on_diffs(diffs)

        return SyncCycleResult(
            dataset_id=skill.dataset_id,
            tier=tier_label,
            principal_id=principal_id,
            session_generation=session_generation,
            dataset_revision=cursor.dataset_revision,
            freshness=cursor.to_freshness_status(record_count=len(simulated_local)),
            upstream_freshness_state=cursor.upstream_freshness_state,
            stale_reason=cursor.stale_reason,
            upserted=upserts,
            tombstoned_ids=tombstones,
            diffs=diffs,
            t2_triggered_by_count_drop=t2_triggered_by_count_drop,
            t2_aborted_incomplete=t2_aborted_incomplete,
            error=t2_abort_reason if t2_aborted_incomplete else None,
        )

    async def refresh_single_record(
        self,
        skill: SkillManifest,
        token: DelegatedToken,
        record_id: str,
        *,
        principal_id: str,
        session_generation: int,
    ) -> SyncCycleResult:
        """Fetch a single object directly; HTTP 403/404 triggers immediate TOMBSTONE purge."""
        if token.principal_opaque_id != principal_id:
            raise PermissionError(
                f"Delegated token principal {token.principal_opaque_id!r} "
                f"does not match target partition {principal_id!r}"
            )
        if self._active_principal_id is None and self._generation_provider is None:
            self.set_active_session(principal_id, session_generation)
        now = _ensure_utc(self._clock())
        cursor = await self._get_cursor(principal_id, skill.dataset_id, session_generation)
        local_records = await self._store.list_local_records(principal_id, skill.dataset_id)

        raw: dict[str, Any] | None = None
        revoked = False
        revocation_reason = "Revoked or deleted (HTTP 403/404)"
        try:
            async with self._global_sem:
                raw = await asyncio.wait_for(
                    self._provider.fetch_record_by_id(skill, token, record_id),
                    timeout=self.config.request_timeout_seconds,
                )
            if raw is None:
                revoked = True
        except UpstreamSyncError as exc:
            if exc.status_code in (403, 404):
                revoked = True
                revocation_reason = f"Revoked or deleted (HTTP {exc.status_code})"
            else:
                raise
        except PermissionError:
            revoked = True
            revocation_reason = "Permission revoked (403)"
        except FileNotFoundError:
            revoked = True
            revocation_reason = "Record not found (404)"
        except httpx.HTTPStatusError as exc:
            if exc.response.status_code in (403, 404):
                revoked = True
                revocation_reason = f"Revoked or deleted (HTTP {exc.response.status_code})"
            else:
                raise

        if not self._is_generation_current(principal_id, session_generation):
            return SyncCycleResult(
                dataset_id=skill.dataset_id,
                tier=SyncTier.T2_TOMBSTONE if revoked else skill.sync_tier,
                principal_id=principal_id,
                session_generation=session_generation,
                dataset_revision=cursor.dataset_revision,
                freshness=cursor.to_freshness_status(record_count=len(local_records)),
                upstream_freshness_state=cursor.upstream_freshness_state,
                dropped_stale_generation=True,
            )

        upserts: list[WorkfrontRecord] = []
        tombstones: list[str] = []
        diffs: list[DatasetDiff] = []

        if revoked:
            prev = local_records.pop(record_id, None)
            if prev is not None:
                cursor.dataset_revision += 1
                tombstones.append(record_id)
                diffs.append(
                    self._build_tombstone_diff(
                        prev,
                        dataset_revision=cursor.dataset_revision,
                        detected_at=now,
                        server_timestamp=None,
                        sync_tier=SyncTier.T2_TOMBSTONE,
                        reason=revocation_reason,
                    )
                )
        elif raw is not None:
            record = normalize_workfront_record(
                raw, skill, principal_id=principal_id, metadata=self.metadata
            )
            prev = local_records.get(record_id)
            if prev is None or prev.projected_hash != record.projected_hash:
                cursor.dataset_revision += 1
                upserts.append(record)
                local_records[record_id] = record
                op = DiffOperation.CREATED if prev is None else DiffOperation.UPDATED
                changed_fields = (
                    tuple(sorted(record.raw_projected.keys()))
                    if prev is None
                    else diff_projected_fields(prev.raw_projected, record.raw_projected)
                )
                diffs.append(
                    DatasetDiff(
                        diff_id=f"diff-{uuid.uuid4().hex[:12]}",
                        dataset_id=skill.dataset_id,
                        entity_type=skill.entity_type,
                        record_id=record_id,
                        principal_id=principal_id,
                        operation=op,
                        sync_tier=skill.sync_tier,
                        previous_hash=prev.projected_hash if prev else None,
                        new_hash=record.projected_hash,
                        changed_fields=changed_fields,
                        detected_at=now,
                        server_timestamp=record.last_update_date,
                        dataset_revision=cursor.dataset_revision,
                        summary=f"Refreshed {record.entity_type.value} {record.name}",
                    )
                )

        cursor.last_verified_sync_at = now
        cursor.last_known_count = len(local_records)
        if upserts or tombstones:
            await self._store.apply_sync_changes(
                principal_id=principal_id,
                session_generation=session_generation,
                dataset_id=skill.dataset_id,
                upserts=upserts,
                tombstones=tombstones,
                diffs=diffs,
                cursor_state=cursor.to_dict(),
            )
            if self._on_diffs is not None:
                await self._on_diffs(diffs)

        return SyncCycleResult(
            dataset_id=skill.dataset_id,
            tier=SyncTier.T2_TOMBSTONE if revoked else skill.sync_tier,
            principal_id=principal_id,
            session_generation=session_generation,
            dataset_revision=cursor.dataset_revision,
            freshness=cursor.to_freshness_status(record_count=len(local_records)),
            upstream_freshness_state=cursor.upstream_freshness_state,
            stale_reason=cursor.stale_reason,
            upserted=upserts,
            tombstoned_ids=tombstones,
            diffs=diffs,
        )

    async def sync_all_siblings(
        self,
        skills: Sequence[SkillManifest],
        token: DelegatedToken,
        *,
        principal_id: str,
        session_generation: int,
        force_full: bool = False,
        force_t2: bool = False,
    ) -> list[SyncCycleResult]:
        """Sync sibling datasets in topological order with independent cursors."""
        results: list[SyncCycleResult] = []
        for skill in _topological_skill_order(skills):
            res = await self.sync_dataset(
                skill,
                token,
                principal_id=principal_id,
                session_generation=session_generation,
                force_full=force_full,
                force_t2=force_t2,
            )
            results.append(res)
            if res.dropped_stale_generation:
                break
        return results

    async def on_foreground_or_wake(
        self,
        skills: Sequence[SkillManifest],
        token: DelegatedToken,
        *,
        principal_id: str,
        session_generation: int,
    ) -> list[SyncCycleResult]:
        """Coalesce missed ticks after sleep/wake into a single T1 + T2 pass per dataset."""
        self.resume()
        results: list[SyncCycleResult] = []
        for skill in _topological_skill_order(skills):
            res = await self.sync_dataset(
                skill,
                token,
                principal_id=principal_id,
                session_generation=session_generation,
                force_t2=True,
                coalesce=True,
            )
            results.append(res)
            if res.dropped_stale_generation:
                break
        return results

    async def run_daily_reconcile(
        self,
        skill: SkillManifest,
        token: DelegatedToken,
        *,
        principal_id: str,
        session_generation: int,
    ) -> SyncCycleResult:
        """Execute full daily authoritative snapshot reconciliation."""
        return await self.sync_dataset(
            skill,
            token,
            principal_id=principal_id,
            session_generation=session_generation,
            force_full=True,
            force_t2=True,
            tier_label=SyncTier.DAILY_RECONCILE,
        )

    async def run_due_ticks(
        self,
        skills: Sequence[SkillManifest],
        token: DelegatedToken,
        *,
        principal_id: str,
        session_generation: int,
    ) -> list[SyncCycleResult]:
        """Run whichever datasets are currently due; skips cleanly when paused."""
        if self._paused:
            return []
        now = _ensure_utc(self._clock())
        results: list[SyncCycleResult] = []
        for skill in _topological_skill_order(skills):
            cursor = await self._get_cursor(principal_id, skill.dataset_id, session_generation)
            if cursor.next_daily_due_at is not None and now >= cursor.next_daily_due_at:
                res = await self.run_daily_reconcile(
                    skill,
                    token,
                    principal_id=principal_id,
                    session_generation=session_generation,
                )
                results.append(res)
            elif cursor.next_t1_due_at is None or now >= cursor.next_t1_due_at:
                res = await self.sync_dataset(
                    skill,
                    token,
                    principal_id=principal_id,
                    session_generation=session_generation,
                    coalesce=True,
                )
                results.append(res)
        return results
