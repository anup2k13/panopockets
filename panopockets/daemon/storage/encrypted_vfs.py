"""Pure in-memory EncryptedMemoryBackend serving /datasets and /memory strictly from RAM."""

from __future__ import annotations

import fnmatch
import json
import re
import threading
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any

from panopockets.common.models import WorkfrontRecord

_DATASETS_PREFIX = "/datasets"
_MEMORY_PREFIX = "/memory"


class VFSPermissionError(PermissionError):
    """Raised on unauthorized path access or writes to read-only /datasets/."""


class VFSNotFoundError(FileNotFoundError):
    """Raised when reading/editing a nonexistent virtual file."""


@dataclass(frozen=True)
class VFSEntry:
    """Directory listing entry returned by EncryptedMemoryBackend.ls()."""

    path: str
    is_dir: bool
    size_bytes: int = 0
    read_only: bool = True


@dataclass(frozen=True)
class VFSGrepMatch:
    """Line-level match returned by EncryptedMemoryBackend.grep()."""

    path: str
    line_number: int
    line: str


def _normalize_vfs_path(path: str) -> str:
    if not path or "\x00" in path or "\\" in path:
        raise VFSPermissionError(f"Invalid VFS path: {path!r}")
    if not path.startswith("/"):
        raise VFSPermissionError(f"VFS path must be absolute: {path!r}")
    if "//" in path:
        raise VFSPermissionError(f"Non-canonical VFS path forbidden: {path!r}")
    segments = [seg for seg in path.split("/") if seg]
    for seg in segments:
        if seg in (".", ".."):
            raise VFSPermissionError(f"Path traversal forbidden in VFS path: {path!r}")
    if not segments:
        return "/"
    return "/" + "/".join(segments)


def _ensure_allowed_namespace(norm_path: str) -> None:
    if norm_path == "/":
        return
    if norm_path == _DATASETS_PREFIX or norm_path.startswith(_DATASETS_PREFIX + "/"):
        return
    if norm_path == _MEMORY_PREFIX or norm_path.startswith(_MEMORY_PREFIX + "/"):
        return
    raise VFSPermissionError(f"Access outside /datasets and /memory is forbidden: {norm_path!r}")


def _record_to_json(record: WorkfrontRecord) -> str:
    return json.dumps(record.model_dump(mode="json"), indent=2, sort_keys=True, ensure_ascii=False)


def _safe_segment(segment: str) -> str:
    cleaned = segment.strip()
    if not cleaned or "/" in cleaned or "\\" in cleaned or "\x00" in cleaned or cleaned in (".", ".."):
        raise VFSPermissionError(f"Unsafe VFS segment: {segment!r}")
    return cleaned


class EncryptedMemoryBackend:
    """In-memory virtual filesystem for deepagents VFS reuse (zero plaintext files on disk).

    Mount policy:
    - `/datasets/<dataset_id>/<record_id>.json`: strictly READ-ONLY to agent/user writes.
    - `/memory/<name>.md`: writable RAM overlay carrying optional provenance metadata.
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._datasets: dict[str, str] = {}
        self._dataset_records: dict[tuple[str, str], WorkfrontRecord] = {}
        self._memory: dict[str, str] = {}
        self._memory_metadata: dict[str, dict[str, Any]] = {}

    def _dataset_path(self, dataset_id: str, record_id: str) -> str:
        ds = _safe_segment(dataset_id)
        rid = _safe_segment(record_id)
        return f"{_DATASETS_PREFIX}/{ds}/{rid}.json"

    def _memory_path(self, name: str) -> str:
        clean = _safe_segment(name)
        if not clean.endswith(".md"):
            clean = f"{clean}.md"
        return f"{_MEMORY_PREFIX}/{clean}"

    # ------------------------------------------------------------------
    # Internal daemon sync hooks (populate/purge /datasets strictly in RAM)
    # ------------------------------------------------------------------

    def load_records(self, records: Sequence[WorkfrontRecord]) -> int:
        """Replace in-memory /datasets view from decrypted records."""
        populated: dict[str, str] = {}
        rec_map: dict[tuple[str, str], WorkfrontRecord] = {}
        for rec in records:
            populated[self._dataset_path(rec.dataset_id, rec.record_id)] = _record_to_json(rec)
            rec_map[(rec.dataset_id, rec.record_id)] = rec
        with self._lock:
            self._datasets = populated
            self._dataset_records = rec_map
        return len(populated)

    def upsert_dataset_record(self, record: WorkfrontRecord) -> str:
        path = self._dataset_path(record.dataset_id, record.record_id)
        rendered = _record_to_json(record)
        with self._lock:
            self._datasets[path] = rendered
            self._dataset_records[(record.dataset_id, record.record_id)] = record
        return path

    def remove_dataset_record(self, dataset_id: str, record_id: str) -> bool:
        path = self._dataset_path(dataset_id, record_id)
        with self._lock:
            self._dataset_records.pop((dataset_id, record_id), None)
            return self._datasets.pop(path, None) is not None

    def list_dataset_records(self, dataset_id: str | None = None) -> list[WorkfrontRecord]:
        """Return decrypted in-RAM WorkfrontRecords owned by this vault instance."""
        with self._lock:
            if dataset_id is None:
                items = list(self._dataset_records.values())
            else:
                items = [
                    rec
                    for (ds, _rid), rec in self._dataset_records.items()
                    if ds == dataset_id
                ]
        return sorted(items, key=lambda r: r.last_update_date, reverse=True)

    def load_memories(self, memories: Sequence[dict[str, Any]]) -> int:
        """Replace in-memory /memory view from decrypted user_memory rows."""
        loaded: dict[str, str] = {}
        meta: dict[str, dict[str, Any]] = {}
        for item in memories:
            path = self._memory_path(str(item["name"]))
            loaded[path] = str(item["content"])
            meta[path] = dict(item.get("metadata") or {})
        with self._lock:
            self._memory = loaded
            self._memory_metadata = meta
        return len(loaded)

    def wipe(self) -> None:
        """Immediately drop all decrypted dataset and memory buffers from RAM."""
        with self._lock:
            self._datasets.clear()
            self._dataset_records.clear()
            self._memory.clear()
            self._memory_metadata.clear()

    # ------------------------------------------------------------------
    # Public VFS operations (compatible with deepagents backend patterns)
    # ------------------------------------------------------------------

    def _all_files_locked(self) -> dict[str, tuple[str, bool]]:
        combined: dict[str, tuple[str, bool]] = {}
        for p, content in self._datasets.items():
            combined[p] = (content, True)
        for p, content in self._memory.items():
            combined[p] = (content, False)
        return combined

    def ls(self, path: str = "/") -> list[VFSEntry]:
        norm = _normalize_vfs_path(path)
        _ensure_allowed_namespace(norm)
        with self._lock:
            all_files = self._all_files_locked()
            if norm == "/":
                return [
                    VFSEntry(path=_DATASETS_PREFIX, is_dir=True, read_only=True),
                    VFSEntry(path=_MEMORY_PREFIX, is_dir=True, read_only=False),
                ]
            if norm in all_files:
                content, ro = all_files[norm]
                return [
                    VFSEntry(
                        path=norm,
                        is_dir=False,
                        size_bytes=len(content.encode("utf-8")),
                        read_only=ro,
                    )
                ]
            prefix = norm + "/"
            dirs: set[str] = set()
            entries: list[VFSEntry] = []
            for file_path, (content, ro) in sorted(all_files.items()):
                if not file_path.startswith(prefix):
                    continue
                remainder = file_path[len(prefix) :]
                if "/" in remainder:
                    child_dir = prefix + remainder.split("/", 1)[0]
                    if child_dir not in dirs:
                        dirs.add(child_dir)
                        entries.append(
                            VFSEntry(
                                path=child_dir,
                                is_dir=True,
                                read_only=child_dir.startswith(_DATASETS_PREFIX),
                            )
                        )
                else:
                    entries.append(
                        VFSEntry(
                            path=file_path,
                            is_dir=False,
                            size_bytes=len(content.encode("utf-8")),
                            read_only=ro,
                        )
                    )
            return sorted(entries, key=lambda e: e.path)

    def ls_info(self, path: str = "/") -> list[dict[str, Any]]:
        """Dict-formatted directory listing matching deepagents BackendProtocol style."""
        return [
            {
                "path": e.path,
                "is_dir": e.is_dir,
                "size": e.size_bytes,
                "read_only": e.read_only,
            }
            for e in self.ls(path)
        ]

    def read(self, path: str, *, offset: int = 0, limit: int = 2000) -> str:
        norm = _normalize_vfs_path(path)
        _ensure_allowed_namespace(norm)
        if offset < 0 or limit < 1:
            raise ValueError("offset must be >= 0 and limit must be >= 1")
        with self._lock:
            all_files = self._all_files_locked()
            item = all_files.get(norm)
        if item is None:
            raise VFSNotFoundError(f"Virtual file not found: {norm!r}")
        content, _ = item
        lines = content.splitlines()
        if offset == 0 and limit >= len(lines):
            return content
        return "\n".join(lines[offset : offset + limit])

    def grep(
        self,
        pattern: str,
        *,
        path_prefix: str = "/",
        max_matches: int = 50,
        ignore_case: bool = True,
    ) -> list[VFSGrepMatch]:
        norm_prefix = _normalize_vfs_path(path_prefix)
        _ensure_allowed_namespace(norm_prefix)
        if max_matches <= 0:
            return []
        flags = re.IGNORECASE if ignore_case else 0
        try:
            compiled = re.compile(pattern, flags)
        except re.error:
            compiled = re.compile(re.escape(pattern), flags)

        matches: list[VFSGrepMatch] = []
        with self._lock:
            all_files = sorted(self._all_files_locked().items())
        for file_path, (content, _) in all_files:
            if norm_prefix != "/" and not (
                file_path == norm_prefix or file_path.startswith(norm_prefix + "/")
            ):
                continue
            for line_no, line in enumerate(content.splitlines(), start=1):
                if compiled.search(line):
                    matches.append(VFSGrepMatch(path=file_path, line_number=line_no, line=line))
                    if len(matches) >= max_matches:
                        return matches
        return matches

    def glob(self, pattern: str, *, path_prefix: str = "/") -> list[str]:
        norm_prefix = _normalize_vfs_path(path_prefix)
        _ensure_allowed_namespace(norm_prefix)
        with self._lock:
            paths = sorted(self._all_files_locked().keys())
        matched: list[str] = []
        for file_path in paths:
            if norm_prefix != "/" and not file_path.startswith(norm_prefix.rstrip("/") + "/"):
                continue
            rel = file_path[len(norm_prefix.rstrip("/")) :].lstrip("/") if norm_prefix != "/" else file_path.lstrip("/")
            if fnmatch.fnmatch(file_path, pattern) or fnmatch.fnmatch(rel, pattern):
                matched.append(file_path)
        return matched

    def _assert_writable_memory_path(self, norm_path: str) -> None:
        if norm_path == _DATASETS_PREFIX or norm_path.startswith(_DATASETS_PREFIX + "/"):
            raise VFSPermissionError(
                f"Write refused: /datasets/ is strictly read-only ({norm_path!r})"
            )
        if not norm_path.startswith(_MEMORY_PREFIX + "/"):
            raise VFSPermissionError(
                f"Write refused: only /memory/*.md is writable ({norm_path!r})"
            )
        relative = norm_path[len(_MEMORY_PREFIX) + 1 :]
        if "/" in relative or not relative.endswith(".md"):
            raise VFSPermissionError(
                f"Write refused: memory entries must be flat /memory/<name>.md files ({norm_path!r})"
            )

    def write(
        self,
        path: str,
        content: str,
        *,
        metadata: dict[str, Any] | None = None,
    ) -> None:
        norm = _normalize_vfs_path(path)
        self._assert_writable_memory_path(norm)
        with self._lock:
            self._memory[norm] = content
            self._memory_metadata[norm] = dict(metadata or {})

    def edit(self, path: str, old: str, new: str) -> None:
        norm = _normalize_vfs_path(path)
        self._assert_writable_memory_path(norm)
        with self._lock:
            current = self._memory.get(norm)
            if current is None:
                raise VFSNotFoundError(f"Memory file not found: {norm!r}")
            if old not in current:
                raise ValueError(f"Target substring not found in {norm!r}")
            self._memory[norm] = current.replace(old, new, 1)

    def delete(self, path: str) -> bool:
        norm = _normalize_vfs_path(path)
        self._assert_writable_memory_path(norm)
        with self._lock:
            self._memory_metadata.pop(norm, None)
            return self._memory.pop(norm, None) is not None

    def get_memory_metadata(self, path: str) -> dict[str, Any]:
        norm = _normalize_vfs_path(path)
        self._assert_writable_memory_path(norm)
        with self._lock:
            return dict(self._memory_metadata.get(norm, {}))
