"""Ephemeral private SQLite :memory: FTS5 index (zero disk persistence)."""

from __future__ import annotations

import asyncio
import contextlib
import re
import sqlite3
import threading
from collections.abc import Sequence
from dataclasses import dataclass
from typing import TYPE_CHECKING

from panopockets.common.models import WorkfrontRecord

if TYPE_CHECKING:
    from panopockets.daemon.storage.encrypted_db import EncryptedDatabase

_TOKEN_RE = re.compile(r"[A-Za-z0-9_]+")


class FTSClosedError(RuntimeError):
    """Raised when querying or mutating an ephemeral FTS5 index after lock/wipe."""


@dataclass(frozen=True)
class FTSSearchHit:
    """Search result returned from the ephemeral :memory: FTS5 index."""

    dataset_id: str
    record_id: str
    entity_type: str
    title: str
    status_label: str
    rank: float


def _doc_key(dataset_id: str, record_id: str) -> str:
    return f"{dataset_id}\x1f{record_id}"


def _build_body(record: WorkfrontRecord) -> str:
    parts: list[str] = [
        record.name,
        record.ref_number or "",
        record.owner_name or "",
        " ".join(record.assignee_names),
        record.status,
        record.status_meta.label if record.status_meta else "",
        record.condition.value.replace("_", " "),
    ]
    for k, v in sorted(record.custom_de_fields.items()):
        parts.append(f"{k} {v}")
    desc = record.raw_projected.get("description")
    if isinstance(desc, str):
        parts.append(desc)
    note_text = record.raw_projected.get("noteText")
    if isinstance(note_text, str):
        parts.append(note_text)
    comment = record.raw_projected.get("comment")
    if isinstance(comment, str):
        parts.append(comment)
    return " ".join(p for p in parts if p)


def _sanitize_fts_query(raw_query: str) -> str:
    """Quote user query tokens so special chars (-, :, *, quotes) cannot break FTS5."""
    tokens = _TOKEN_RE.findall(raw_query)
    if not tokens:
        return ""
    return " AND ".join(f'"{tok}"*' for tok in tokens[:16])


class EphemeralFTSIndex:
    """RAM-only SQLite `:memory:` FTS5 search index wiped immediately on lock/sign-out."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._conn: sqlite3.Connection | None = sqlite3.connect(
            ":memory:",
            check_same_thread=False,
        )
        self._conn.execute("PRAGMA temp_store = MEMORY;")
        self._conn.execute(
            """
            CREATE VIRTUAL TABLE records_fts USING fts5(
                doc_key UNINDEXED,
                dataset_id UNINDEXED,
                record_id UNINDEXED,
                entity_type UNINDEXED,
                title,
                body,
                status_label,
                tokenize = 'unicode61'
            );
            """
        )

    @property
    def is_open(self) -> bool:
        with self._lock:
            return self._conn is not None

    def _require_conn(self) -> sqlite3.Connection:
        if self._conn is None:
            raise FTSClosedError("Ephemeral FTS5 index is closed and wiped")
        return self._conn

    @staticmethod
    def _record_row(record: WorkfrontRecord) -> tuple[str, str, str, str, str, str, str]:
        status_label = record.status_meta.label if record.status_meta else record.status
        return (
            _doc_key(record.dataset_id, record.record_id),
            record.dataset_id,
            record.record_id,
            record.entity_type.value,
            record.name,
            _build_body(record),
            status_label,
        )

    def hydrate_records(self, records: Sequence[WorkfrontRecord]) -> int:
        """Replace index contents in a single fast RAM transaction."""
        rows = [self._record_row(r) for r in records]
        with self._lock:
            conn = self._require_conn()
            with conn:
                conn.execute("DELETE FROM records_fts;")
                if rows:
                    conn.executemany(
                        """
                        INSERT INTO records_fts (
                            doc_key, dataset_id, record_id, entity_type, title, body, status_label
                        ) VALUES (?, ?, ?, ?, ?, ?, ?);
                        """,
                        rows,
                    )
            return len(rows)

    async def hydrate_from_db(self, db: EncryptedDatabase) -> int:
        """Decrypt all records from EncryptedDatabase and hydrate :memory: FTS5 asynchronously."""
        records = await db.list_records()
        return await asyncio.to_thread(self.hydrate_records, records)

    def upsert_record(self, record: WorkfrontRecord) -> None:
        """Atomically replace a single record entry in :memory: FTS5."""
        key = _doc_key(record.dataset_id, record.record_id)
        row = self._record_row(record)
        with self._lock:
            conn = self._require_conn()
            with conn:
                conn.execute("DELETE FROM records_fts WHERE doc_key = ?;", (key,))
                conn.execute(
                    """
                    INSERT INTO records_fts (
                        doc_key, dataset_id, record_id, entity_type, title, body, status_label
                    ) VALUES (?, ?, ?, ?, ?, ?, ?);
                    """,
                    row,
                )

    def delete_record(self, dataset_id: str, record_id: str) -> bool:
        """Purge a record immediately (e.g., on TOMBSTONE or 403/404 revocation)."""
        key = _doc_key(dataset_id, record_id)
        with self._lock:
            conn = self._require_conn()
            with conn:
                cur = conn.execute("DELETE FROM records_fts WHERE doc_key = ?;", (key,))
                return cur.rowcount > 0

    def tombstone_purge(self, dataset_id: str, record_id: str) -> bool:
        """Alias for delete_record emphasizing T2/revocation purge semantics."""
        return self.delete_record(dataset_id, record_id)

    def search(
        self,
        query: str,
        *,
        dataset_id: str | None = None,
        limit: int = 20,
    ) -> list[FTSSearchHit]:
        """Execute a sanitized full-text search against the ephemeral RAM index."""
        safe_query = _sanitize_fts_query(query)
        if not safe_query or limit <= 0:
            return []
        capped_limit = min(limit, 500)
        with self._lock:
            conn = self._require_conn()
            if dataset_id is not None:
                rows = conn.execute(
                    """
                    SELECT dataset_id, record_id, entity_type, title, status_label, bm25(records_fts)
                    FROM records_fts
                    WHERE records_fts MATCH ? AND dataset_id = ?
                    ORDER BY bm25(records_fts)
                    LIMIT ?;
                    """,
                    (safe_query, dataset_id, capped_limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT dataset_id, record_id, entity_type, title, status_label, bm25(records_fts)
                    FROM records_fts
                    WHERE records_fts MATCH ?
                    ORDER BY bm25(records_fts)
                    LIMIT ?;
                    """,
                    (safe_query, capped_limit),
                ).fetchall()
        return [
            FTSSearchHit(
                dataset_id=r[0],
                record_id=r[1],
                entity_type=r[2],
                title=r[3],
                status_label=r[4],
                rank=float(r[5]),
            )
            for r in rows
        ]

    async def asearch(
        self,
        query: str,
        *,
        dataset_id: str | None = None,
        limit: int = 20,
    ) -> list[FTSSearchHit]:
        return await asyncio.to_thread(self.search, query, dataset_id=dataset_id, limit=limit)

    def count(self) -> int:
        with self._lock:
            conn = self._require_conn()
            row = conn.execute("SELECT COUNT(*) FROM records_fts;").fetchone()
            return int(row[0]) if row else 0

    def close_and_wipe(self) -> None:
        """Delete all rows, drop table, and close the :memory: connection immediately."""
        with self._lock:
            if self._conn is None:
                return
            conn = self._conn
            self._conn = None
            try:
                with conn:
                    conn.execute("DELETE FROM records_fts;")
                    conn.execute("DROP TABLE IF EXISTS records_fts;")
            finally:
                conn.close()

    def __del__(self) -> None:  # pragma: no cover - best-effort finalizer
        with contextlib.suppress(Exception):
            self.close_and_wipe()
