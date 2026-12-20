"""Explicit local workspace broker (read-only default) & per-turn ephemeral attachments.

Enforces PLAN.md Section 8.2 invariants:
- ZERO ambient home mounts (`~/Documents`, `~/Desktop`, `~/Downloads`, `~`, `/`).
- Explicit single user-selected workspace (`~/PanoPockets Workspace/`), canonicalized via
  `os.path.realpath()` to defeat symlink/hardlink/APFS case-folding escapes.
- Max 10 MB file size cap and secret-pattern path exclusion.
- Per-turn drag-and-drop attachments encrypted ephemerally in RAM (AES-256-GCM; zero disk leaks).
- Heavy extraction runs in a dedicated Lane-5 ThreadPoolExecutor.
- Every excerpt is stamped `source=LOCAL_FILE, trusted=False`.
"""

from __future__ import annotations

import asyncio
import fnmatch
import os
import threading
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from panopockets.common.crypto import (
    decrypt_aes_gcm,
    encrypt_aes_gcm,
    generate_csprng_hex,
    generate_master_key,
    sha256_hex,
)
from panopockets.common.models import (
    DataClassification,
    ProvenanceChunk,
    TaintSource,
)

MAX_FILE_SIZE_BYTES = 10 * 1024 * 1024  # 10 MB
MAX_EXCERPT_BYTES = 32 * 1024  # 32 KiB per read excerpt

FORBIDDEN_AMBIENT_DIRS: tuple[str, ...] = ("Documents", "Desktop", "Downloads")
DEFAULT_EXCLUDED_GLOBS: tuple[str, ...] = (
    ".env",
    ".env.*",
    "*.pem",
    "*.key",
    "*.p12",
    "id_rsa*",
    "*credentials*",
    ".git",
    ".git/*",
)


class FileBrokerError(RuntimeError):
    """Base error for local file broker operations."""


class WorkspaceSecurityError(PermissionError):
    """Raised on forbidden ambient mounts, symlink escapes, or secret-file access."""


@dataclass(frozen=True)
class AttachmentRecord:
    """Metadata handle for an ephemerally encrypted per-turn attachment."""

    attachment_id: str
    principal_id: str
    thread_id: str
    filename: str
    size_bytes: int
    sha256: str
    uploaded_at: datetime


@dataclass
class _EncryptedAttachmentBlob:
    record: AttachmentRecord
    nonce: bytes
    ciphertext: bytes
    aad: bytes


def _is_excluded_name(rel_posix: str, excluded_globs: tuple[str, ...]) -> bool:
    parts = rel_posix.split("/")
    lower_rel = rel_posix.lower()
    for pattern in excluded_globs:
        pat = pattern.lower()
        if fnmatch.fnmatch(lower_rel, pat):
            return True
        for part in parts:
            if fnmatch.fnmatch(part.lower(), pat):
                return True
    return False


def _validate_workspace_root(path: Path) -> Path:
    if "\x00" in str(path):
        raise WorkspaceSecurityError("Workspace path contains NUL byte")
    expanded = path.expanduser()
    home = Path(os.path.realpath(Path.home()))
    # Check forbidden ambient directories BEFORE calling stat()/exists() so macOS TCC
    # or sandboxes cannot raise raw PermissionError on ~/Desktop or ~/Documents.
    candidate_real = Path(os.path.realpath(expanded))
    if candidate_real == Path(candidate_real.anchor) or candidate_real == home:
        raise WorkspaceSecurityError(
            f"Refusing broad ambient workspace mount: {candidate_real}"
        )
    for forbidden in FORBIDDEN_AMBIENT_DIRS:
        forbidden_dir = Path(os.path.realpath(home / forbidden))
        try:
            candidate_real.relative_to(forbidden_dir)
            raise WorkspaceSecurityError(
                f"Ambient mount under ~/{forbidden} is forbidden by policy: {candidate_real}"
            )
        except ValueError:
            continue
    if not candidate_real.exists() or not candidate_real.is_dir():
        raise FileBrokerError(f"Workspace directory does not exist: {candidate_real}")
    return candidate_real


def _resolve_contained_path(
    root_real: Path,
    relpath: str,
    excluded_globs: tuple[str, ...] = DEFAULT_EXCLUDED_GLOBS,
) -> Path:
    if not relpath or "\x00" in relpath or "\\" in relpath:
        raise WorkspaceSecurityError(f"Unsafe relative path: {relpath!r}")
    if relpath.startswith("/") or relpath.startswith("~"):
        raise WorkspaceSecurityError(f"Absolute path forbidden in workspace broker: {relpath!r}")
    parts = relpath.split("/")
    if any(p in ("", ".", "..") for p in parts):
        raise WorkspaceSecurityError(f"Path traversal forbidden in workspace broker: {relpath!r}")

    candidate = root_real / relpath
    # Reject symlinks anywhere along the path if they resolve outside root_real.
    real_target = Path(os.path.realpath(candidate))
    try:
        common = Path(os.path.commonpath([str(root_real), str(real_target)]))
    except ValueError as exc:
        raise WorkspaceSecurityError(f"Path escape rejected: {relpath!r}") from exc
    if common != root_real or real_target == root_real:
        raise WorkspaceSecurityError(
            f"Symlink or path escape outside workspace rejected: {relpath!r}"
        )

    # Extra APFS case-folding / symlink check: reject explicit symlink pointing to an excluded file.
    if candidate.is_symlink():
        link_rel = real_target.relative_to(root_real).as_posix()
        if _is_excluded_name(link_rel, excluded_globs):
            raise WorkspaceSecurityError(f"Symlink to excluded secret file rejected: {relpath!r}")
    return real_target


def _extract_text_sync(data: bytes, filename: str, max_bytes: int) -> str:
    lower = filename.lower()
    if lower.endswith((".md", ".txt", ".csv", ".tsv", ".json", ".yaml", ".yml", ".log")):
        text = data.decode("utf-8", errors="replace")
    else:
        # Safe UTF-8 preview fallback without spawning unsafe external parsers.
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError:
            return f"[Binary attachment {filename} ({len(data)} bytes) — text extraction unsupported in v1 PoC]"
    encoded = text.encode("utf-8")
    if len(encoded) <= max_bytes:
        return text
    return encoded[:max_bytes].decode("utf-8", errors="ignore") + "\n...[truncated]"


class LocalFileBroker:
    """Explicit read-only workspace broker + ephemeral encrypted drag-and-drop store (Lane 5)."""

    def __init__(
        self,
        *,
        max_file_size_bytes: int = MAX_FILE_SIZE_BYTES,
        max_excerpt_bytes: int = MAX_EXCERPT_BYTES,
        excluded_globs: tuple[str, ...] = DEFAULT_EXCLUDED_GLOBS,
        ephemeral_key: bytes | None = None,
        max_workers: int = 2,
    ) -> None:
        self._max_file_size_bytes = max_file_size_bytes
        self._max_excerpt_bytes = max_excerpt_bytes
        self._excluded_globs = excluded_globs
        self._ephemeral_key = bytearray(ephemeral_key or generate_master_key())
        if len(self._ephemeral_key) != 32:
            raise ValueError("ephemeral_key must be exactly 32 bytes")
        self._executor = ThreadPoolExecutor(
            max_workers=max(1, max_workers),
            thread_name_prefix="panopockets-file-broker",
        )
        self._lock = threading.Lock()
        self._workspace_root: Path | None = None
        self._attachments: dict[str, _EncryptedAttachmentBlob] = {}

    @property
    def workspace_root(self) -> Path | None:
        with self._lock:
            return self._workspace_root

    def select_workspace(self, path: Path | str) -> Path:
        """Bind a single explicit user-selected read-only workspace folder."""
        validated = _validate_workspace_root(Path(path))
        with self._lock:
            self._workspace_root = validated
        return validated

    def clear_workspace(self) -> None:
        with self._lock:
            self._workspace_root = None

    def _require_workspace(self) -> Path:
        with self._lock:
            root = self._workspace_root
        if root is None:
            raise FileBrokerError("No explicit workspace folder has been selected")
        return root

    def _list_files_sync(self, root_real: Path, max_files: int) -> list[str]:
        results: list[str] = []
        for dirpath, dirnames, filenames in os.walk(root_real, followlinks=False):
            # Prune excluded directories like .git.
            dirnames[:] = sorted(
                d for d in dirnames if not _is_excluded_name(d, self._excluded_globs)
            )
            for fname in sorted(filenames):
                full = Path(dirpath) / fname
                rel = full.relative_to(root_real).as_posix()
                if _is_excluded_name(rel, self._excluded_globs):
                    continue
                if full.is_symlink():
                    try:
                        real_target = Path(os.path.realpath(full))
                        if Path(os.path.commonpath([str(root_real), str(real_target)])) != root_real:
                            continue
                    except ValueError:
                        continue
                results.append(rel)
                if len(results) >= max_files:
                    return results
        return results

    async def list_files(self, *, max_files: int = 200) -> list[str]:
        root = self._require_workspace()
        return await asyncio.get_running_loop().run_in_executor(
            self._executor,
            self._list_files_sync,
            root,
            max_files,
        )

    def _read_file_sync(
        self,
        root_real: Path,
        relpath: str,
        principal_id: str,
    ) -> ProvenanceChunk:
        if _is_excluded_name(relpath, self._excluded_globs):
            raise WorkspaceSecurityError(f"Access to excluded secret file denied: {relpath!r}")
        target = _resolve_contained_path(root_real, relpath, self._excluded_globs)
        if not target.is_file():
            raise FileNotFoundError(f"Workspace file not found: {relpath!r}")
        stat_res = target.stat()
        if stat_res.st_size > self._max_file_size_bytes:
            raise FileBrokerError(
                f"File {relpath!r} exceeds max size ({stat_res.st_size} > {self._max_file_size_bytes})"
            )
        # Double-check real relative name against excluded globs (defeats symlink/case-folding aliases).
        real_rel = target.relative_to(root_real).as_posix()
        if _is_excluded_name(real_rel, self._excluded_globs):
            raise WorkspaceSecurityError(f"Access to excluded secret file denied: {real_rel!r}")
        raw = target.read_bytes()
        excerpt = _extract_text_sync(raw, target.name, self._max_excerpt_bytes)
        return ProvenanceChunk(
            chunk_id=f"file-{generate_csprng_hex(16)[:12]}",
            source=TaintSource.LOCAL_FILE,
            resource_id=f"workspace:{real_rel}",
            principal_id=principal_id,
            classification=DataClassification.INTERNAL,
            fetched_at=datetime.now(UTC),
            trusted=False,  # Local workspace files are ALWAYS untrusted.
            content=excerpt,
            metadata={"filename": target.name, "size_bytes": len(raw), "read_only": True},
            sha256=sha256_hex(raw),
        )

    async def read_workspace_file(
        self,
        relpath: str,
        *,
        principal_id: str,
    ) -> ProvenanceChunk:
        root = self._require_workspace()
        return await asyncio.get_running_loop().run_in_executor(
            self._executor,
            self._read_file_sync,
            root,
            relpath,
            principal_id,
        )

    # ------------------------------------------------------------------
    # Mode B: Ephemeral Encrypted Per-Turn Drag-and-Drop Attachments
    # ------------------------------------------------------------------

    async def store_attachment(
        self,
        *,
        principal_id: str,
        thread_id: str,
        filename: str,
        data: bytes,
    ) -> AttachmentRecord:
        safe_name = Path(filename.replace("\\", "/")).name
        if not safe_name or safe_name in (".", "..") or "\x00" in safe_name:
            raise WorkspaceSecurityError(f"Invalid attachment filename: {filename!r}")
        if _is_excluded_name(safe_name, self._excluded_globs):
            raise WorkspaceSecurityError(f"Attachment matches excluded secret pattern: {safe_name!r}")
        if len(data) > self._max_file_size_bytes:
            raise FileBrokerError(
                f"Attachment {safe_name!r} exceeds max size ({len(data)} > {self._max_file_size_bytes})"
            )
        att_id = f"att-{generate_csprng_hex(16)[:16]}"
        digest = sha256_hex(data)
        aad = f"{principal_id}|{thread_id}|{att_id}|{safe_name}".encode()

        def _encrypt() -> tuple[bytes, bytes]:
            with self._lock:
                key = bytes(self._ephemeral_key)
            return encrypt_aes_gcm(key, data, aad)

        ciphertext, nonce = await asyncio.get_running_loop().run_in_executor(
            self._executor,
            _encrypt,
        )
        record = AttachmentRecord(
            attachment_id=att_id,
            principal_id=principal_id,
            thread_id=thread_id,
            filename=safe_name,
            size_bytes=len(data),
            sha256=digest,
            uploaded_at=datetime.now(UTC),
        )
        with self._lock:
            self._attachments[att_id] = _EncryptedAttachmentBlob(
                record=record,
                nonce=nonce,
                ciphertext=ciphertext,
                aad=aad,
            )
        return record

    async def read_attachment(
        self,
        attachment_id: str,
        *,
        principal_id: str,
        thread_id: str,
    ) -> ProvenanceChunk:
        with self._lock:
            blob = self._attachments.get(attachment_id)
            if blob is None:
                raise FileNotFoundError(f"Attachment {attachment_id!r} not found")
            if blob.record.principal_id != principal_id:
                raise WorkspaceSecurityError("Cross-principal attachment access denied")
            if blob.record.thread_id != thread_id:
                raise WorkspaceSecurityError("Cross-thread attachment access denied")
            key = bytes(self._ephemeral_key)

        def _decrypt_and_extract() -> str:
            raw = decrypt_aes_gcm(key, blob.ciphertext, blob.nonce, blob.aad)
            return _extract_text_sync(raw, blob.record.filename, self._max_excerpt_bytes)

        excerpt = await asyncio.get_running_loop().run_in_executor(
            self._executor,
            _decrypt_and_extract,
        )
        return ProvenanceChunk(
            chunk_id=f"attchunk-{generate_csprng_hex(16)[:12]}",
            source=TaintSource.LOCAL_FILE,
            resource_id=f"attachment:{blob.record.attachment_id}:{blob.record.filename}",
            principal_id=principal_id,
            classification=DataClassification.INTERNAL,
            fetched_at=datetime.now(UTC),
            trusted=False,  # Attached files are ALWAYS untrusted.
            content=excerpt,
            metadata={
                "attachment_id": blob.record.attachment_id,
                "filename": blob.record.filename,
                "size_bytes": blob.record.size_bytes,
            },
            sha256=blob.record.sha256,
        )

    def remove_attachment(self, attachment_id: str) -> bool:
        with self._lock:
            return self._attachments.pop(attachment_id, None) is not None

    def clear_thread_attachments(self, thread_id: str) -> int:
        with self._lock:
            to_drop = [k for k, v in self._attachments.items() if v.record.thread_id == thread_id]
            for k in to_drop:
                self._attachments.pop(k, None)
            return len(to_drop)

    def clear_all_attachments(self) -> int:
        with self._lock:
            count = len(self._attachments)
            self._attachments.clear()
            return count

    def wipe_and_close(self) -> None:
        with self._lock:
            self._attachments.clear()
            self._workspace_root = None
            for i in range(len(self._ephemeral_key)):
                self._ephemeral_key[i] = 0
        self._executor.shutdown(wait=False, cancel_futures=True)
