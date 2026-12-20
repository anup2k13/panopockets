"""Encrypted SQLite WAL store (Lane 3 single writer + Lane 4 RO pool), checkpointer, and audit sink."""

from __future__ import annotations

import asyncio
import base64
import concurrent.futures
import contextlib
import hashlib
import hmac
import json
import os
import queue
import sqlite3
import stat
import threading
import urllib.parse
from collections.abc import AsyncIterator, Callable, Iterator, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from langgraph.checkpoint.base import (
    WRITES_IDX_MAP,
    BaseCheckpointSaver,
    ChannelVersions,
    Checkpoint,
    CheckpointMetadata,
    CheckpointTuple,
    PendingWrite,
    RunnableConfig,
    SerializerProtocol,
    get_checkpoint_id,
    get_checkpoint_metadata,
)

from panopockets.common.crypto import (
    build_record_aad,
    canonical_json_bytes,
    decrypt_aes_gcm,
    encrypt_aes_gcm,
)
from panopockets.common.models import (
    AuditEvent,
    DatasetDiff,
    WorkfrontRecord,
)
from panopockets.daemon.storage.keystore import SubkeyBundle

SCHEMA_VERSION = 1

_SENSITIVE_METADATA_SUBSTRINGS: tuple[str, ...] = (
    "token",
    "secret",
    "password",
    "api_key",
    "apikey",
    "authorization",
    "private_key",
    "credential",
    "cookie",
    "bearer",
    "nonce",
)

_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS dataset_records (
    row_id TEXT PRIMARY KEY,
    dataset_key TEXT NOT NULL,
    schema_version INTEGER NOT NULL,
    updated_at_epoch REAL NOT NULL,
    nonce BLOB NOT NULL,
    ciphertext BLOB NOT NULL,
    aad_sha256 BLOB NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_dataset_records_ds ON dataset_records(dataset_key);

CREATE TABLE IF NOT EXISTS dataset_diffs (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    row_id TEXT UNIQUE NOT NULL,
    dataset_key TEXT NOT NULL,
    schema_version INTEGER NOT NULL,
    detected_at_epoch REAL NOT NULL,
    nonce BLOB NOT NULL,
    ciphertext BLOB NOT NULL,
    aad_sha256 BLOB NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_dataset_diffs_ds_seq ON dataset_diffs(dataset_key, seq DESC);

CREATE TABLE IF NOT EXISTS checkpoints (
    row_id TEXT PRIMARY KEY,
    thread_key TEXT NOT NULL,
    checkpoint_ns_key TEXT NOT NULL,
    checkpoint_id TEXT NOT NULL,
    created_at_epoch REAL NOT NULL,
    schema_version INTEGER NOT NULL,
    nonce BLOB NOT NULL,
    ciphertext BLOB NOT NULL,
    aad_sha256 BLOB NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_checkpoints_lookup
    ON checkpoints(thread_key, checkpoint_ns_key, checkpoint_id DESC);

CREATE TABLE IF NOT EXISTS checkpoint_writes (
    row_id TEXT PRIMARY KEY,
    thread_key TEXT NOT NULL,
    checkpoint_ns_key TEXT NOT NULL,
    checkpoint_id TEXT NOT NULL,
    task_key TEXT NOT NULL,
    write_idx INTEGER NOT NULL,
    schema_version INTEGER NOT NULL,
    nonce BLOB NOT NULL,
    ciphertext BLOB NOT NULL,
    aad_sha256 BLOB NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_checkpoint_writes_lookup
    ON checkpoint_writes(thread_key, checkpoint_ns_key, checkpoint_id, write_idx);

CREATE TABLE IF NOT EXISTS user_memory (
    row_id TEXT PRIMARY KEY,
    schema_version INTEGER NOT NULL,
    updated_at_epoch REAL NOT NULL,
    expires_at_epoch REAL,
    nonce BLOB NOT NULL,
    ciphertext BLOB NOT NULL,
    aad_sha256 BLOB NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_events (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    row_id TEXT UNIQUE NOT NULL,
    category_key TEXT NOT NULL,
    timestamp_epoch REAL NOT NULL,
    schema_version INTEGER NOT NULL,
    nonce BLOB NOT NULL,
    ciphertext BLOB NOT NULL,
    aad_sha256 BLOB NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_audit_events_cat_seq ON audit_events(category_key, seq DESC);

CREATE TABLE IF NOT EXISTS sync_cursors (
    row_id TEXT PRIMARY KEY,
    dataset_key TEXT UNIQUE NOT NULL,
    schema_version INTEGER NOT NULL,
    updated_at_epoch REAL NOT NULL,
    nonce BLOB NOT NULL,
    ciphertext BLOB NOT NULL,
    aad_sha256 BLOB NOT NULL
);
"""


class StorageClosedError(RuntimeError):
    """Raised when attempting to read/write a closed EncryptedDatabase."""


def _utc_now() -> datetime:
    return datetime.now(UTC)


def _to_epoch(dt: datetime | None) -> float | None:
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC).timestamp()
    return dt.astimezone(UTC).timestamp()


def _hmac_key(key: bytes, value: str) -> str:
    return hmac.new(key, value.encode("utf-8"), hashlib.sha256).hexdigest()


def _aad_digest(aad: bytes) -> bytes:
    return hashlib.sha256(aad).digest()


def _sanitize_audit_metadata(obj: Any) -> Any:
    if isinstance(obj, dict):
        sanitized: dict[str, Any] = {}
        for k, v in obj.items():
            key_str = str(k)
            lower = key_str.lower()
            if any(marker in lower for marker in _SENSITIVE_METADATA_SUBSTRINGS):
                sanitized[key_str] = "<redacted>"
            else:
                sanitized[key_str] = _sanitize_audit_metadata(v)
        return sanitized
    if isinstance(obj, (list, tuple)):
        return [_sanitize_audit_metadata(item) for item in obj]
    return obj


def _chmod_0600_best_effort(path: Path) -> None:
    if path.exists():
        with contextlib.suppress(OSError):
            os.chmod(path, stat.S_IRUSR | stat.S_IWUSR)


class EncryptedDatabase:
    """AES-256-GCM encrypted SQLite WAL store with zero plaintext columns or on-disk FTS5.

    - Lane 3 (writes): bounded `asyncio.Queue` drained FIFO into a single dedicated
      background writer thread that exclusively owns the read-write SQLite connection.
    - Lane 4 (reads): bounded pool of `?mode=ro` WAL connections (`PRAGMA temp_store=MEMORY`).
    """

    def __init__(
        self,
        db_path: Path,
        principal_id: str,
        subkeys: SubkeyBundle,
        *,
        read_pool_size: int = 4,
        write_queue_maxsize: int = 256,
        generation_checker: Callable[[int], None] | None = None,
    ) -> None:
        if read_pool_size < 1:
            raise ValueError("read_pool_size must be >= 1")
        self._db_path = db_path
        self._principal_id = principal_id
        self._subkeys = subkeys
        self._read_pool_size = read_pool_size
        self._write_queue_maxsize = write_queue_maxsize
        self._generation_checker = generation_checker

        self._closed = False
        self._state_lock = threading.Lock()
        self._thread_queue: queue.Queue[
            tuple[Callable[[sqlite3.Connection], Any], concurrent.futures.Future[Any]] | None
        ] = queue.Queue()
        self._writer_ready = threading.Event()
        self._writer_init_error: BaseException | None = None
        self._writer_thread = threading.Thread(
            target=self._writer_loop,
            name=f"panopockets-sqlite-writer-{principal_id[:8]}",
            daemon=True,
        )
        self._writer_thread.start()
        self._writer_ready.wait(timeout=10.0)
        if self._writer_init_error is not None:
            raise self._writer_init_error

        # Read-only connection pool (usable from both sync and async callers).
        self._ro_connections: list[sqlite3.Connection] = []
        self._ro_pool: queue.Queue[sqlite3.Connection] = queue.Queue(maxsize=read_pool_size)
        self._init_read_pool()

        # Async write actor queue (Lane 3) lazily bound to the active event loop.
        self._loop: asyncio.AbstractEventLoop | None = None
        self._async_write_queue: asyncio.Queue[
            tuple[Callable[[sqlite3.Connection], Any], asyncio.Future[Any]] | None
        ] | None = None
        self._writer_pump_task: asyncio.Task[None] | None = None

    @property
    def db_path(self) -> Path:
        return self._db_path

    @property
    def principal_id(self) -> str:
        return self._principal_id

    @property
    def is_closed(self) -> bool:
        with self._state_lock:
            return self._closed

    def _assert_open(self) -> None:
        with self._state_lock:
            if self._closed:
                raise StorageClosedError(f"EncryptedDatabase for {self._principal_id!r} is closed")

    def _check_generation(self, session_generation: int | None) -> None:
        if self._generation_checker is not None and session_generation is not None:
            self._generation_checker(session_generation)

    def _writer_loop(self) -> None:
        conn: sqlite3.Connection | None = None
        try:
            self._db_path.parent.mkdir(parents=True, exist_ok=True)
            conn = sqlite3.connect(
                str(self._db_path),
                isolation_level=None,
                check_same_thread=True,
            )
            conn.execute("PRAGMA journal_mode = WAL;")
            conn.execute("PRAGMA synchronous = NORMAL;")
            conn.execute("PRAGMA temp_store = MEMORY;")
            conn.execute("PRAGMA secure_delete = ON;")
            conn.execute("PRAGMA foreign_keys = ON;")
            conn.execute("PRAGMA busy_timeout = 5000;")
            conn.executescript(_SCHEMA_SQL)
            _chmod_0600_best_effort(self._db_path)
            _chmod_0600_best_effort(self._db_path.with_name(self._db_path.name + "-wal"))
            _chmod_0600_best_effort(self._db_path.with_name(self._db_path.name + "-shm"))
        except BaseException as exc:
            self._writer_init_error = exc
            if conn is not None:
                conn.close()
            self._writer_ready.set()
            return

        self._writer_ready.set()
        try:
            while True:
                item = self._thread_queue.get()
                if item is None:
                    break
                fn, fut = item
                if fut.set_running_or_notify_cancel():
                    try:
                        result = fn(conn)
                    except BaseException as exc:
                        fut.set_exception(exc)
                    else:
                        fut.set_result(result)
        finally:
            with contextlib.suppress(sqlite3.Error):
                conn.execute("PRAGMA wal_checkpoint(TRUNCATE);")
            conn.close()

    def _init_read_pool(self) -> None:
        encoded = urllib.parse.quote(str(self._db_path.resolve()), safe="/:")
        ro_uri = f"file:{encoded}?mode=ro"
        for _ in range(self._read_pool_size):
            conn = sqlite3.connect(
                ro_uri,
                uri=True,
                check_same_thread=False,
            )
            conn.execute("PRAGMA temp_store = MEMORY;")
            conn.execute("PRAGMA query_only = ON;")
            conn.execute("PRAGMA busy_timeout = 5000;")
            self._ro_connections.append(conn)
            self._ro_pool.put(conn)

    async def start(self) -> None:
        """Bind the async Lane-3 write queue & pump to the current event loop."""
        self._assert_open()
        loop = asyncio.get_running_loop()
        if self._loop is loop and self._writer_pump_task is not None and not self._writer_pump_task.done():
            return
        self._loop = loop
        self._async_write_queue = asyncio.Queue(maxsize=self._write_queue_maxsize)
        self._writer_pump_task = loop.create_task(
            self._async_writer_pump(),
            name=f"panopockets-async-write-pump-{self._principal_id[:8]}",
        )

    async def _async_writer_pump(self) -> None:
        assert self._async_write_queue is not None
        while True:
            item = await self._async_write_queue.get()
            try:
                if item is None:
                    return
                fn, afut = item
                if afut.cancelled():
                    continue
                try:
                    result = await asyncio.to_thread(self._submit_write_sync, fn)
                except BaseException as exc:
                    if not afut.done():
                        afut.set_exception(exc)
                else:
                    if not afut.done():
                        afut.set_result(result)
            finally:
                self._async_write_queue.task_done()

    def _submit_write_sync(self, fn: Callable[[sqlite3.Connection], Any]) -> Any:
        self._assert_open()
        fut: concurrent.futures.Future[Any] = concurrent.futures.Future()
        self._thread_queue.put((fn, fut))
        return fut.result()

    async def _submit_write_async(self, fn: Callable[[sqlite3.Connection], Any]) -> Any:
        self._assert_open()
        loop = asyncio.get_running_loop()
        if self._loop is not loop or self._async_write_queue is None:
            await self.start()
        assert self._async_write_queue is not None
        afut: asyncio.Future[Any] = loop.create_future()
        await self._async_write_queue.put((fn, afut))
        return await afut

    def _run_read_sync(self, fn: Callable[[sqlite3.Connection], Any]) -> Any:
        self._assert_open()
        conn = self._ro_pool.get()
        try:
            return fn(conn)
        finally:
            self._ro_pool.put(conn)

    async def _run_read_async(self, fn: Callable[[sqlite3.Connection], Any]) -> Any:
        return await asyncio.to_thread(self._run_read_sync, fn)

    def _encrypt_payload(
        self,
        *,
        domain: str,
        table: str,
        row_id: str,
        payload: dict[str, Any],
    ) -> tuple[bytes, bytes, bytes]:
        key = self._subkeys.get(domain)
        aad = build_record_aad(self._principal_id, table, row_id, SCHEMA_VERSION)
        plaintext = canonical_json_bytes(payload)
        ciphertext, nonce = encrypt_aes_gcm(key, plaintext, aad)
        return nonce, ciphertext, _aad_digest(aad)

    def _decrypt_payload(
        self,
        *,
        domain: str,
        table: str,
        row_id: str,
        schema_version: int,
        nonce: bytes,
        ciphertext: bytes,
    ) -> dict[str, Any]:
        key = self._subkeys.get(domain)
        aad = build_record_aad(self._principal_id, table, row_id, schema_version)
        plaintext = decrypt_aes_gcm(key, ciphertext, nonce, aad)
        return json.loads(plaintext.decode("utf-8"))

    # ------------------------------------------------------------------
    # Schema & Hygiene Helpers
    # ------------------------------------------------------------------

    async def list_sqlite_objects(self) -> list[tuple[str, str]]:
        """Inspect sqlite_master (used by security tests to assert zero FTS5 tables on disk)."""

        def _query(conn: sqlite3.Connection) -> list[tuple[str, str]]:
            rows = conn.execute("SELECT type, name FROM sqlite_master ORDER BY type, name;").fetchall()
            return [(str(r[0]), str(r[1])) for r in rows]

        return await self._run_read_async(_query)

    # ------------------------------------------------------------------
    # dataset_records (key domain: k_records)
    # ------------------------------------------------------------------

    def _record_keys(self, dataset_id: str, record_id: str) -> tuple[str, str]:
        k = self._subkeys.k_records
        return _hmac_key(k, f"ds|{dataset_id}"), _hmac_key(k, f"rec|{dataset_id}|{record_id}")

    async def upsert_record(self, record: WorkfrontRecord, *, session_generation: int) -> None:
        await self.upsert_records_batch([record], session_generation=session_generation)

    async def upsert_records_batch(
        self,
        records: Sequence[WorkfrontRecord],
        *,
        session_generation: int,
    ) -> None:
        self._check_generation(session_generation)
        if not records:
            return
        rows: list[tuple[Any, ...]] = []
        for record in records:
            if record.principal_id != self._principal_id:
                raise ValueError(
                    f"Cross-principal write rejected: record.principal_id={record.principal_id!r} "
                    f"!= vault principal {self._principal_id!r}"
                )
            ds_key, row_id = self._record_keys(record.dataset_id, record.record_id)
            nonce, ciphertext, aad_hash = self._encrypt_payload(
                domain="k_records",
                table="dataset_records",
                row_id=row_id,
                payload=record.model_dump(mode="json"),
            )
            rows.append(
                (
                    row_id,
                    ds_key,
                    SCHEMA_VERSION,
                    _to_epoch(record.last_update_date) or 0.0,
                    nonce,
                    ciphertext,
                    aad_hash,
                )
            )

        def _write(conn: sqlite3.Connection) -> None:
            self._check_generation(session_generation)
            conn.execute("BEGIN IMMEDIATE;")
            try:
                conn.executemany(
                    """
                    INSERT INTO dataset_records (
                        row_id, dataset_key, schema_version, updated_at_epoch,
                        nonce, ciphertext, aad_sha256
                    ) VALUES (?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(row_id) DO UPDATE SET
                        dataset_key = excluded.dataset_key,
                        schema_version = excluded.schema_version,
                        updated_at_epoch = excluded.updated_at_epoch,
                        nonce = excluded.nonce,
                        ciphertext = excluded.ciphertext,
                        aad_sha256 = excluded.aad_sha256;
                    """,
                    rows,
                )
                conn.execute("COMMIT;")
            except BaseException:
                conn.execute("ROLLBACK;")
                raise

        await self._submit_write_async(_write)

    async def delete_record(
        self,
        dataset_id: str,
        record_id: str,
        *,
        session_generation: int,
    ) -> bool:
        self._check_generation(session_generation)
        _, row_id = self._record_keys(dataset_id, record_id)

        def _write(conn: sqlite3.Connection) -> bool:
            self._check_generation(session_generation)
            conn.execute("BEGIN IMMEDIATE;")
            try:
                cur = conn.execute("DELETE FROM dataset_records WHERE row_id = ?;", (row_id,))
                conn.execute("COMMIT;")
                return cur.rowcount > 0
            except BaseException:
                conn.execute("ROLLBACK;")
                raise

        return bool(await self._submit_write_async(_write))

    async def get_record(self, dataset_id: str, record_id: str) -> WorkfrontRecord | None:
        _, row_id = self._record_keys(dataset_id, record_id)

        def _read(conn: sqlite3.Connection) -> tuple[int, bytes, bytes] | None:
            row = conn.execute(
                "SELECT schema_version, nonce, ciphertext FROM dataset_records WHERE row_id = ?;",
                (row_id,),
            ).fetchone()
            return (int(row[0]), bytes(row[1]), bytes(row[2])) if row else None

        found = await self._run_read_async(_read)
        if found is None:
            return None
        payload = self._decrypt_payload(
            domain="k_records",
            table="dataset_records",
            row_id=row_id,
            schema_version=found[0],
            nonce=found[1],
            ciphertext=found[2],
        )
        return WorkfrontRecord.model_validate(payload)

    async def list_records(self, dataset_id: str | None = None) -> list[WorkfrontRecord]:
        ds_key = _hmac_key(self._subkeys.k_records, f"ds|{dataset_id}") if dataset_id else None

        def _read(conn: sqlite3.Connection) -> list[tuple[str, int, bytes, bytes]]:
            if ds_key is not None:
                rows = conn.execute(
                    """
                    SELECT row_id, schema_version, nonce, ciphertext
                    FROM dataset_records WHERE dataset_key = ?
                    ORDER BY updated_at_epoch DESC;
                    """,
                    (ds_key,),
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT row_id, schema_version, nonce, ciphertext
                    FROM dataset_records ORDER BY updated_at_epoch DESC;
                    """
                ).fetchall()
            return [(str(r[0]), int(r[1]), bytes(r[2]), bytes(r[3])) for r in rows]

        raw_rows = await self._run_read_async(_read)
        return [
            WorkfrontRecord.model_validate(
                self._decrypt_payload(
                    domain="k_records",
                    table="dataset_records",
                    row_id=row_id,
                    schema_version=schema_ver,
                    nonce=nonce,
                    ciphertext=ct,
                )
            )
            for row_id, schema_ver, nonce, ct in raw_rows
        ]

    async def count_records(self, dataset_id: str | None = None) -> int:
        ds_key = _hmac_key(self._subkeys.k_records, f"ds|{dataset_id}") if dataset_id else None

        def _read(conn: sqlite3.Connection) -> int:
            if ds_key is not None:
                row = conn.execute(
                    "SELECT COUNT(*) FROM dataset_records WHERE dataset_key = ?;",
                    (ds_key,),
                ).fetchone()
            else:
                row = conn.execute("SELECT COUNT(*) FROM dataset_records;").fetchone()
            return int(row[0]) if row else 0

        return int(await self._run_read_async(_read))

    # ------------------------------------------------------------------
    # sync_cursors (key domain: k_records, distinct table AAD: sync_cursors)
    # ------------------------------------------------------------------

    async def set_sync_cursor(
        self,
        dataset_id: str,
        cursor_payload: dict[str, Any],
        *,
        session_generation: int,
    ) -> None:
        self._check_generation(session_generation)
        k = self._subkeys.k_records
        ds_key = _hmac_key(k, f"ds|{dataset_id}")
        row_id = _hmac_key(k, f"cursor|{dataset_id}")
        nonce, ciphertext, aad_hash = self._encrypt_payload(
            domain="k_records",
            table="sync_cursors",
            row_id=row_id,
            payload={"dataset_id": dataset_id, "cursor": cursor_payload},
        )
        now_epoch = _utc_now().timestamp()

        def _write(conn: sqlite3.Connection) -> None:
            self._check_generation(session_generation)
            conn.execute("BEGIN IMMEDIATE;")
            try:
                conn.execute(
                    """
                    INSERT INTO sync_cursors (
                        row_id, dataset_key, schema_version, updated_at_epoch,
                        nonce, ciphertext, aad_sha256
                    ) VALUES (?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(row_id) DO UPDATE SET
                        schema_version = excluded.schema_version,
                        updated_at_epoch = excluded.updated_at_epoch,
                        nonce = excluded.nonce,
                        ciphertext = excluded.ciphertext,
                        aad_sha256 = excluded.aad_sha256;
                    """,
                    (row_id, ds_key, SCHEMA_VERSION, now_epoch, nonce, ciphertext, aad_hash),
                )
                conn.execute("COMMIT;")
            except BaseException:
                conn.execute("ROLLBACK;")
                raise

        await self._submit_write_async(_write)

    async def get_sync_cursor(self, dataset_id: str) -> dict[str, Any] | None:
        row_id = _hmac_key(self._subkeys.k_records, f"cursor|{dataset_id}")

        def _read(conn: sqlite3.Connection) -> tuple[int, bytes, bytes] | None:
            row = conn.execute(
                "SELECT schema_version, nonce, ciphertext FROM sync_cursors WHERE row_id = ?;",
                (row_id,),
            ).fetchone()
            return (int(row[0]), bytes(row[1]), bytes(row[2])) if row else None

        found = await self._run_read_async(_read)
        if found is None:
            return None
        decrypted = self._decrypt_payload(
            domain="k_records",
            table="sync_cursors",
            row_id=row_id,
            schema_version=found[0],
            nonce=found[1],
            ciphertext=found[2],
        )
        return dict(decrypted["cursor"])

    # ------------------------------------------------------------------
    # dataset_diffs (key domain: k_diffs)
    # ------------------------------------------------------------------

    async def append_diff(self, diff: DatasetDiff, *, session_generation: int) -> None:
        self._check_generation(session_generation)
        if diff.principal_id != self._principal_id:
            raise ValueError("Cross-principal diff write rejected")
        k = self._subkeys.k_diffs
        ds_key = _hmac_key(k, f"ds|{diff.dataset_id}")
        row_id = _hmac_key(k, f"diff|{diff.diff_id}")
        nonce, ciphertext, aad_hash = self._encrypt_payload(
            domain="k_diffs",
            table="dataset_diffs",
            row_id=row_id,
            payload=diff.model_dump(mode="json"),
        )
        detected_epoch = _to_epoch(diff.detected_at) or _utc_now().timestamp()

        def _write(conn: sqlite3.Connection) -> None:
            self._check_generation(session_generation)
            conn.execute("BEGIN IMMEDIATE;")
            try:
                conn.execute(
                    """
                    INSERT OR REPLACE INTO dataset_diffs (
                        row_id, dataset_key, schema_version, detected_at_epoch,
                        nonce, ciphertext, aad_sha256
                    ) VALUES (?, ?, ?, ?, ?, ?, ?);
                    """,
                    (row_id, ds_key, SCHEMA_VERSION, detected_epoch, nonce, ciphertext, aad_hash),
                )
                conn.execute("COMMIT;")
            except BaseException:
                conn.execute("ROLLBACK;")
                raise

        await self._submit_write_async(_write)

    async def list_diffs(
        self,
        dataset_id: str | None = None,
        *,
        limit: int = 100,
    ) -> list[DatasetDiff]:
        ds_key = _hmac_key(self._subkeys.k_diffs, f"ds|{dataset_id}") if dataset_id else None

        def _read(conn: sqlite3.Connection) -> list[tuple[str, int, bytes, bytes]]:
            if ds_key is not None:
                rows = conn.execute(
                    """
                    SELECT row_id, schema_version, nonce, ciphertext
                    FROM dataset_diffs WHERE dataset_key = ?
                    ORDER BY seq DESC LIMIT ?;
                    """,
                    (ds_key, limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT row_id, schema_version, nonce, ciphertext
                    FROM dataset_diffs ORDER BY seq DESC LIMIT ?;
                    """,
                    (limit,),
                ).fetchall()
            return [(str(r[0]), int(r[1]), bytes(r[2]), bytes(r[3])) for r in rows]

        raw_rows = await self._run_read_async(_read)
        return [
            DatasetDiff.model_validate(
                self._decrypt_payload(
                    domain="k_diffs",
                    table="dataset_diffs",
                    row_id=row_id,
                    schema_version=schema_ver,
                    nonce=nonce,
                    ciphertext=ct,
                )
            )
            for row_id, schema_ver, nonce, ct in raw_rows
        ]

    # ------------------------------------------------------------------
    # user_memory (key domain: k_memory)
    # ------------------------------------------------------------------

    async def put_memory(
        self,
        name: str,
        content: str,
        *,
        metadata: dict[str, Any] | None = None,
        expires_at: datetime | None = None,
        session_generation: int,
    ) -> None:
        self._check_generation(session_generation)
        row_id = _hmac_key(self._subkeys.k_memory, f"mem|{name}")
        now = _utc_now()
        payload = {
            "name": name,
            "content": content,
            "metadata": dict(metadata or {}),
            "updated_at": now.isoformat(),
            "expires_at": expires_at.isoformat() if expires_at else None,
        }
        nonce, ciphertext, aad_hash = self._encrypt_payload(
            domain="k_memory",
            table="user_memory",
            row_id=row_id,
            payload=payload,
        )
        updated_epoch = now.timestamp()
        exp_epoch = _to_epoch(expires_at)

        def _write(conn: sqlite3.Connection) -> None:
            self._check_generation(session_generation)
            conn.execute("BEGIN IMMEDIATE;")
            try:
                conn.execute(
                    """
                    INSERT INTO user_memory (
                        row_id, schema_version, updated_at_epoch, expires_at_epoch,
                        nonce, ciphertext, aad_sha256
                    ) VALUES (?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(row_id) DO UPDATE SET
                        schema_version = excluded.schema_version,
                        updated_at_epoch = excluded.updated_at_epoch,
                        expires_at_epoch = excluded.expires_at_epoch,
                        nonce = excluded.nonce,
                        ciphertext = excluded.ciphertext,
                        aad_sha256 = excluded.aad_sha256;
                    """,
                    (row_id, SCHEMA_VERSION, updated_epoch, exp_epoch, nonce, ciphertext, aad_hash),
                )
                conn.execute("COMMIT;")
            except BaseException:
                conn.execute("ROLLBACK;")
                raise

        await self._submit_write_async(_write)

    async def get_memory(self, name: str, *, now: datetime | None = None) -> dict[str, Any] | None:
        row_id = _hmac_key(self._subkeys.k_memory, f"mem|{name}")
        ref_epoch = (now or _utc_now()).timestamp()

        def _read(conn: sqlite3.Connection) -> tuple[int, float | None, bytes, bytes] | None:
            row = conn.execute(
                """
                SELECT schema_version, expires_at_epoch, nonce, ciphertext
                FROM user_memory WHERE row_id = ?;
                """,
                (row_id,),
            ).fetchone()
            return (
                (int(row[0]), float(row[1]) if row[1] is not None else None, bytes(row[2]), bytes(row[3]))
                if row
                else None
            )

        found = await self._run_read_async(_read)
        if found is None:
            return None
        schema_ver, exp_epoch, nonce, ct = found
        if exp_epoch is not None and exp_epoch <= ref_epoch:
            return None
        return self._decrypt_payload(
            domain="k_memory",
            table="user_memory",
            row_id=row_id,
            schema_version=schema_ver,
            nonce=nonce,
            ciphertext=ct,
        )

    async def list_memories(self, *, now: datetime | None = None) -> list[dict[str, Any]]:
        ref_epoch = (now or _utc_now()).timestamp()

        def _read(conn: sqlite3.Connection) -> list[tuple[str, int, bytes, bytes]]:
            rows = conn.execute(
                """
                SELECT row_id, schema_version, nonce, ciphertext
                FROM user_memory
                WHERE expires_at_epoch IS NULL OR expires_at_epoch > ?
                ORDER BY updated_at_epoch DESC;
                """,
                (ref_epoch,),
            ).fetchall()
            return [(str(r[0]), int(r[1]), bytes(r[2]), bytes(r[3])) for r in rows]

        raw_rows = await self._run_read_async(_read)
        return [
            self._decrypt_payload(
                domain="k_memory",
                table="user_memory",
                row_id=row_id,
                schema_version=schema_ver,
                nonce=nonce,
                ciphertext=ct,
            )
            for row_id, schema_ver, nonce, ct in raw_rows
        ]

    async def delete_memory(self, name: str, *, session_generation: int) -> bool:
        self._check_generation(session_generation)
        row_id = _hmac_key(self._subkeys.k_memory, f"mem|{name}")

        def _write(conn: sqlite3.Connection) -> bool:
            self._check_generation(session_generation)
            conn.execute("BEGIN IMMEDIATE;")
            try:
                cur = conn.execute("DELETE FROM user_memory WHERE row_id = ?;", (row_id,))
                conn.execute("COMMIT;")
                return cur.rowcount > 0
            except BaseException:
                conn.execute("ROLLBACK;")
                raise

        return bool(await self._submit_write_async(_write))

    # ------------------------------------------------------------------
    # audit_events (key domain: k_audit)
    # ------------------------------------------------------------------

    async def append_audit_event(
        self,
        event: AuditEvent,
        *,
        session_generation: int | None = None,
    ) -> None:
        effective_gen = session_generation if session_generation is not None else event.session_generation
        self._check_generation(effective_gen)
        sanitized = event.model_copy(
            update={"metadata": _sanitize_audit_metadata(event.metadata)}
        )
        k = self._subkeys.k_audit
        row_id = _hmac_key(k, f"audit|{sanitized.event_id}")
        category_key = _hmac_key(k, f"cat|{sanitized.category}")
        nonce, ciphertext, aad_hash = self._encrypt_payload(
            domain="k_audit",
            table="audit_events",
            row_id=row_id,
            payload=sanitized.model_dump(mode="json"),
        )
        ts_epoch = _to_epoch(sanitized.timestamp) or _utc_now().timestamp()

        def _write(conn: sqlite3.Connection) -> None:
            self._check_generation(effective_gen)
            conn.execute("BEGIN IMMEDIATE;")
            try:
                conn.execute(
                    """
                    INSERT INTO audit_events (
                        row_id, category_key, timestamp_epoch, schema_version,
                        nonce, ciphertext, aad_sha256
                    ) VALUES (?, ?, ?, ?, ?, ?, ?);
                    """,
                    (row_id, category_key, ts_epoch, SCHEMA_VERSION, nonce, ciphertext, aad_hash),
                )
                conn.execute("COMMIT;")
            except BaseException:
                conn.execute("ROLLBACK;")
                raise

        await self._submit_write_async(_write)

    async def list_audit_events(
        self,
        *,
        principal_id: str | None = None,
        category: str | None = None,
        limit: int = 100,
    ) -> list[AuditEvent]:
        cat_key = _hmac_key(self._subkeys.k_audit, f"cat|{category}") if category else None

        def _read(conn: sqlite3.Connection) -> list[tuple[str, int, bytes, bytes]]:
            if cat_key is not None:
                rows = conn.execute(
                    """
                    SELECT row_id, schema_version, nonce, ciphertext
                    FROM audit_events WHERE category_key = ?
                    ORDER BY seq DESC LIMIT ?;
                    """,
                    (cat_key, max(limit * 2, limit)),
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT row_id, schema_version, nonce, ciphertext
                    FROM audit_events ORDER BY seq DESC LIMIT ?;
                    """,
                    (max(limit * 2, limit),),
                ).fetchall()
            return [(str(r[0]), int(r[1]), bytes(r[2]), bytes(r[3])) for r in rows]

        raw_rows = await self._run_read_async(_read)
        events: list[AuditEvent] = []
        for row_id, schema_ver, nonce, ct in raw_rows:
            evt = AuditEvent.model_validate(
                self._decrypt_payload(
                    domain="k_audit",
                    table="audit_events",
                    row_id=row_id,
                    schema_version=schema_ver,
                    nonce=nonce,
                    ciphertext=ct,
                )
            )
            if principal_id is not None and evt.principal_id != principal_id:
                continue
            events.append(evt)
            if len(events) >= limit:
                break
        return events

    # ------------------------------------------------------------------
    # Encrypted checkpoints storage (key domain: k_checkpoints)
    # ------------------------------------------------------------------

    def _cp_keys(self, thread_id: str, checkpoint_ns: str) -> tuple[str, str]:
        k = self._subkeys.k_checkpoints
        return _hmac_key(k, f"th|{thread_id}"), _hmac_key(k, f"ns|{checkpoint_ns}")

    def put_checkpoint_sync(
        self,
        *,
        thread_id: str,
        checkpoint_ns: str,
        checkpoint_id: str,
        parent_checkpoint_id: str | None,
        checkpoint_blob_typed: tuple[str, bytes],
        metadata_blob_typed: tuple[str, bytes],
        session_generation: int | None = None,
    ) -> None:
        self._check_generation(session_generation)
        thread_key, ns_key = self._cp_keys(thread_id, checkpoint_ns)
        row_id = _hmac_key(
            self._subkeys.k_checkpoints,
            f"cp|{thread_id}|{checkpoint_ns}|{checkpoint_id}",
        )
        payload = {
            "thread_id": thread_id,
            "checkpoint_ns": checkpoint_ns,
            "checkpoint_id": checkpoint_id,
            "parent_checkpoint_id": parent_checkpoint_id,
            "checkpoint_type": checkpoint_blob_typed[0],
            "checkpoint_b64": base64.b64encode(checkpoint_blob_typed[1]).decode("ascii"),
            "metadata_type": metadata_blob_typed[0],
            "metadata_b64": base64.b64encode(metadata_blob_typed[1]).decode("ascii"),
        }
        nonce, ciphertext, aad_hash = self._encrypt_payload(
            domain="k_checkpoints",
            table="checkpoints",
            row_id=row_id,
            payload=payload,
        )
        now_epoch = _utc_now().timestamp()

        def _write(conn: sqlite3.Connection) -> None:
            self._check_generation(session_generation)
            conn.execute("BEGIN IMMEDIATE;")
            try:
                conn.execute(
                    """
                    INSERT INTO checkpoints (
                        row_id, thread_key, checkpoint_ns_key, checkpoint_id,
                        created_at_epoch, schema_version, nonce, ciphertext, aad_sha256
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(row_id) DO UPDATE SET
                        created_at_epoch = excluded.created_at_epoch,
                        schema_version = excluded.schema_version,
                        nonce = excluded.nonce,
                        ciphertext = excluded.ciphertext,
                        aad_sha256 = excluded.aad_sha256;
                    """,
                    (
                        row_id,
                        thread_key,
                        ns_key,
                        checkpoint_id,
                        now_epoch,
                        SCHEMA_VERSION,
                        nonce,
                        ciphertext,
                        aad_hash,
                    ),
                )
                conn.execute("COMMIT;")
            except BaseException:
                conn.execute("ROLLBACK;")
                raise

        self._submit_write_sync(_write)

    def put_checkpoint_writes_sync(
        self,
        *,
        thread_id: str,
        checkpoint_ns: str,
        checkpoint_id: str,
        task_id: str,
        task_path: str,
        writes: Sequence[tuple[str, str, bytes]],
        session_generation: int | None = None,
    ) -> None:
        self._check_generation(session_generation)
        thread_key, ns_key = self._cp_keys(thread_id, checkpoint_ns)
        task_key = _hmac_key(self._subkeys.k_checkpoints, f"task|{task_id}")
        rows: list[tuple[Any, ...]] = []
        for idx, (channel, val_type, val_bytes) in enumerate(writes):
            write_idx = WRITES_IDX_MAP.get(channel, idx)
            row_id = _hmac_key(
                self._subkeys.k_checkpoints,
                f"cpw|{thread_id}|{checkpoint_ns}|{checkpoint_id}|{task_id}|{write_idx}",
            )
            payload = {
                "task_id": task_id,
                "task_path": task_path,
                "channel": channel,
                "value_type": val_type,
                "value_b64": base64.b64encode(val_bytes).decode("ascii"),
            }
            nonce, ciphertext, aad_hash = self._encrypt_payload(
                domain="k_checkpoints",
                table="checkpoint_writes",
                row_id=row_id,
                payload=payload,
            )
            rows.append(
                (
                    row_id,
                    thread_key,
                    ns_key,
                    checkpoint_id,
                    task_key,
                    write_idx,
                    SCHEMA_VERSION,
                    nonce,
                    ciphertext,
                    aad_hash,
                )
            )
        if not rows:
            return

        def _write(conn: sqlite3.Connection) -> None:
            self._check_generation(session_generation)
            conn.execute("BEGIN IMMEDIATE;")
            try:
                conn.executemany(
                    """
                    INSERT OR IGNORE INTO checkpoint_writes (
                        row_id, thread_key, checkpoint_ns_key, checkpoint_id,
                        task_key, write_idx, schema_version, nonce, ciphertext, aad_sha256
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
                    """,
                    rows,
                )
                conn.execute("COMMIT;")
            except BaseException:
                conn.execute("ROLLBACK;")
                raise

        self._submit_write_sync(_write)

    def fetch_checkpoint_rows_sync(
        self,
        *,
        thread_id: str | None = None,
        checkpoint_ns: str | None = None,
        checkpoint_id: str | None = None,
        before_checkpoint_id: str | None = None,
        limit: int | None = None,
    ) -> list[dict[str, Any]]:
        clauses: list[str] = []
        params: list[Any] = []
        k = self._subkeys.k_checkpoints
        if thread_id is not None:
            clauses.append("thread_key = ?")
            params.append(_hmac_key(k, f"th|{thread_id}"))
        if checkpoint_ns is not None:
            clauses.append("checkpoint_ns_key = ?")
            params.append(_hmac_key(k, f"ns|{checkpoint_ns}"))
        if checkpoint_id is not None:
            clauses.append("checkpoint_id = ?")
            params.append(checkpoint_id)
        if before_checkpoint_id is not None:
            clauses.append("checkpoint_id < ?")
            params.append(before_checkpoint_id)

        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        limit_sql = f"LIMIT {int(limit)}" if limit is not None else ""

        def _read(conn: sqlite3.Connection) -> list[tuple[str, int, bytes, bytes]]:
            rows = conn.execute(
                f"""
                SELECT row_id, schema_version, nonce, ciphertext
                FROM checkpoints {where}
                ORDER BY checkpoint_id DESC {limit_sql};
                """,
                params,
            ).fetchall()
            return [(str(r[0]), int(r[1]), bytes(r[2]), bytes(r[3])) for r in rows]

        raw_rows = self._run_read_sync(_read)
        return [
            self._decrypt_payload(
                domain="k_checkpoints",
                table="checkpoints",
                row_id=row_id,
                schema_version=schema_ver,
                nonce=nonce,
                ciphertext=ct,
            )
            for row_id, schema_ver, nonce, ct in raw_rows
        ]

    def fetch_checkpoint_writes_sync(
        self,
        *,
        thread_id: str,
        checkpoint_ns: str,
        checkpoint_id: str,
    ) -> list[dict[str, Any]]:
        thread_key, ns_key = self._cp_keys(thread_id, checkpoint_ns)

        def _read(conn: sqlite3.Connection) -> list[tuple[str, int, bytes, bytes]]:
            rows = conn.execute(
                """
                SELECT row_id, schema_version, nonce, ciphertext
                FROM checkpoint_writes
                WHERE thread_key = ? AND checkpoint_ns_key = ? AND checkpoint_id = ?
                ORDER BY write_idx ASC;
                """,
                (thread_key, ns_key, checkpoint_id),
            ).fetchall()
            return [(str(r[0]), int(r[1]), bytes(r[2]), bytes(r[3])) for r in rows]

        raw_rows = self._run_read_sync(_read)
        return [
            self._decrypt_payload(
                domain="k_checkpoints",
                table="checkpoint_writes",
                row_id=row_id,
                schema_version=schema_ver,
                nonce=nonce,
                ciphertext=ct,
            )
            for row_id, schema_ver, nonce, ct in raw_rows
        ]

    def delete_thread_sync(self, thread_id: str, *, session_generation: int | None = None) -> None:
        self._check_generation(session_generation)
        thread_key = _hmac_key(self._subkeys.k_checkpoints, f"th|{thread_id}")

        def _write(conn: sqlite3.Connection) -> None:
            self._check_generation(session_generation)
            conn.execute("BEGIN IMMEDIATE;")
            try:
                conn.execute("DELETE FROM checkpoints WHERE thread_key = ?;", (thread_key,))
                conn.execute("DELETE FROM checkpoint_writes WHERE thread_key = ?;", (thread_key,))
                conn.execute("COMMIT;")
            except BaseException:
                conn.execute("ROLLBACK;")
                raise

        self._submit_write_sync(_write)

    # ------------------------------------------------------------------
    # Graceful Close
    # ------------------------------------------------------------------

    async def close(self) -> None:
        """Stop async write pump, drain/stop writer thread, and close all RO connections."""
        with self._state_lock:
            if self._closed:
                return
            self._closed = True

        if self._async_write_queue is not None and self._writer_pump_task is not None:
            try:
                await self._async_write_queue.put(None)
                await self._writer_pump_task
            except Exception:
                pass
            self._writer_pump_task = None
            self._async_write_queue = None

        self._thread_queue.put(None)
        await asyncio.to_thread(self._writer_thread.join, 5.0)

        for conn in self._ro_connections:
            with contextlib.suppress(sqlite3.Error):
                conn.close()
        self._ro_connections.clear()


class EncryptedAuditSink:
    """AuditSink port implementation backed by AES-256-GCM encrypted SQLite rows."""

    def __init__(
        self,
        db: EncryptedDatabase,
        *,
        session_generation_provider: Callable[[], int | None] | None = None,
    ) -> None:
        self._db = db
        self._gen_provider = session_generation_provider

    async def record(self, event: AuditEvent) -> None:
        gen = self._gen_provider() if self._gen_provider is not None else event.session_generation
        await self._db.append_audit_event(event, session_generation=gen)

    async def query(
        self,
        *,
        principal_id: str | None = None,
        category: str | None = None,
        limit: int = 100,
    ) -> list[AuditEvent]:
        return await self._db.list_audit_events(
            principal_id=principal_id,
            category=category,
            limit=limit,
        )

    async def flush(self) -> None:
        # All writes commit immediately via the serialized Lane-3 writer actor.
        return None

    async def close(self) -> None:
        await self.flush()


class EncryptedSqliteSaver(BaseCheckpointSaver[str]):
    """LangGraph BaseCheckpointSaver encrypting all checkpoints & writes with k_checkpoints."""

    def __init__(
        self,
        db: EncryptedDatabase,
        *,
        serde: SerializerProtocol | None = None,
        session_generation_provider: Callable[[], int | None] | None = None,
    ) -> None:
        super().__init__(serde=serde)
        self._db = db
        self._gen_provider = session_generation_provider

    def _current_gen(self) -> int | None:
        return self._gen_provider() if self._gen_provider is not None else None

    def _to_tuple(self, payload: dict[str, Any]) -> CheckpointTuple:
        thread_id = str(payload["thread_id"])
        checkpoint_ns = str(payload["checkpoint_ns"])
        checkpoint_id = str(payload["checkpoint_id"])
        parent_id = payload.get("parent_checkpoint_id")

        cp: Checkpoint = self.serde.loads_typed(
            (str(payload["checkpoint_type"]), base64.b64decode(payload["checkpoint_b64"]))
        )
        meta: CheckpointMetadata = self.serde.loads_typed(
            (str(payload["metadata_type"]), base64.b64decode(payload["metadata_b64"]))
        )
        raw_writes = self._db.fetch_checkpoint_writes_sync(
            thread_id=thread_id,
            checkpoint_ns=checkpoint_ns,
            checkpoint_id=checkpoint_id,
        )
        pending_writes: list[PendingWrite] = [
            (
                str(w["task_id"]),
                str(w["channel"]),
                self.serde.loads_typed((str(w["value_type"]), base64.b64decode(w["value_b64"]))),
            )
            for w in raw_writes
        ]
        parent_config: RunnableConfig | None = None
        if parent_id:
            parent_config = {
                "configurable": {
                    "thread_id": thread_id,
                    "checkpoint_ns": checkpoint_ns,
                    "checkpoint_id": str(parent_id),
                }
            }
        return CheckpointTuple(
            config={
                "configurable": {
                    "thread_id": thread_id,
                    "checkpoint_ns": checkpoint_ns,
                    "checkpoint_id": checkpoint_id,
                }
            },
            checkpoint=cp,
            metadata=meta,
            parent_config=parent_config,
            pending_writes=pending_writes,
        )

    def get_tuple(self, config: RunnableConfig) -> CheckpointTuple | None:
        configurable = config["configurable"]
        thread_id = str(configurable["thread_id"])
        checkpoint_ns = str(configurable.get("checkpoint_ns", ""))
        checkpoint_id = get_checkpoint_id(config)
        rows = self._db.fetch_checkpoint_rows_sync(
            thread_id=thread_id,
            checkpoint_ns=checkpoint_ns,
            checkpoint_id=checkpoint_id,
            limit=1,
        )
        if not rows:
            return None
        return self._to_tuple(rows[0])

    def list(
        self,
        config: RunnableConfig | None,
        *,
        filter: dict[str, Any] | None = None,
        before: RunnableConfig | None = None,
        limit: int | None = None,
    ) -> Iterator[CheckpointTuple]:
        thread_id: str | None = None
        checkpoint_ns: str | None = None
        if config is not None:
            configurable = config.get("configurable", {})
            if "thread_id" in configurable:
                thread_id = str(configurable["thread_id"])
            if "checkpoint_ns" in configurable:
                checkpoint_ns = str(configurable["checkpoint_ns"])
        before_id = get_checkpoint_id(before) if before else None
        rows = self._db.fetch_checkpoint_rows_sync(
            thread_id=thread_id,
            checkpoint_ns=checkpoint_ns,
            before_checkpoint_id=before_id,
            limit=None if filter else limit,
        )
        yielded = 0
        for payload in rows:
            cp_tuple = self._to_tuple(payload)
            if filter and not all(cp_tuple.metadata.get(k) == v for k, v in filter.items()):
                continue
            yield cp_tuple
            yielded += 1
            if limit is not None and yielded >= limit:
                return

    def put(
        self,
        config: RunnableConfig,
        checkpoint: Checkpoint,
        metadata: CheckpointMetadata,
        new_versions: ChannelVersions,
    ) -> RunnableConfig:
        configurable = config["configurable"]
        thread_id = str(configurable["thread_id"])
        checkpoint_ns = str(configurable.get("checkpoint_ns", ""))
        parent_checkpoint_id = configurable.get("checkpoint_id")
        checkpoint_id = str(checkpoint["id"])
        cp_typed = self.serde.dumps_typed(checkpoint)
        meta_typed = self.serde.dumps_typed(get_checkpoint_metadata(config, metadata))
        self._db.put_checkpoint_sync(
            thread_id=thread_id,
            checkpoint_ns=checkpoint_ns,
            checkpoint_id=checkpoint_id,
            parent_checkpoint_id=str(parent_checkpoint_id) if parent_checkpoint_id else None,
            checkpoint_blob_typed=cp_typed,
            metadata_blob_typed=meta_typed,
            session_generation=self._current_gen(),
        )
        return {
            "configurable": {
                "thread_id": thread_id,
                "checkpoint_ns": checkpoint_ns,
                "checkpoint_id": checkpoint_id,
            }
        }

    def put_writes(
        self,
        config: RunnableConfig,
        writes: Sequence[tuple[str, Any]],
        task_id: str,
        task_path: str = "",
    ) -> None:
        configurable = config["configurable"]
        thread_id = str(configurable["thread_id"])
        checkpoint_ns = str(configurable.get("checkpoint_ns", ""))
        checkpoint_id = str(configurable["checkpoint_id"])
        serialized_writes: list[tuple[str, str, bytes]] = []
        for channel, value in writes:
            val_type, val_bytes = self.serde.dumps_typed(value)
            serialized_writes.append((channel, val_type, val_bytes))
        self._db.put_checkpoint_writes_sync(
            thread_id=thread_id,
            checkpoint_ns=checkpoint_ns,
            checkpoint_id=checkpoint_id,
            task_id=task_id,
            task_path=task_path,
            writes=serialized_writes,
            session_generation=self._current_gen(),
        )

    def delete_thread(self, thread_id: str) -> None:
        self._db.delete_thread_sync(str(thread_id), session_generation=self._current_gen())

    async def aget_tuple(self, config: RunnableConfig) -> CheckpointTuple | None:
        return await asyncio.to_thread(self.get_tuple, config)

    async def alist(
        self,
        config: RunnableConfig | None,
        *,
        filter: dict[str, Any] | None = None,
        before: RunnableConfig | None = None,
        limit: int | None = None,
    ) -> AsyncIterator[CheckpointTuple]:
        items = await asyncio.to_thread(
            lambda: list(self.list(config, filter=filter, before=before, limit=limit))
        )
        for item in items:
            yield item

    async def aput(
        self,
        config: RunnableConfig,
        checkpoint: Checkpoint,
        metadata: CheckpointMetadata,
        new_versions: ChannelVersions,
    ) -> RunnableConfig:
        return await asyncio.to_thread(self.put, config, checkpoint, metadata, new_versions)

    async def aput_writes(
        self,
        config: RunnableConfig,
        writes: Sequence[tuple[str, Any]],
        task_id: str,
        task_path: str = "",
    ) -> None:
        await asyncio.to_thread(self.put_writes, config, writes, task_id, task_path)

    async def adelete_thread(self, thread_id: str) -> None:
        await asyncio.to_thread(self.delete_thread, thread_id)
