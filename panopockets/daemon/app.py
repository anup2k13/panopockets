"""Locked PanoPockets local daemon API with authenticated IPC and zero config endpoints."""

from __future__ import annotations

import asyncio
import base64
import binascii
import contextlib
import hmac
import inspect
import json
import logging
import os
import re
import sys
from collections.abc import AsyncIterator, Callable, Sequence
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import httpx
import python_multipart
from fastapi import Depends, FastAPI, HTTPException, Request, Response
from fastapi.responses import JSONResponse, StreamingResponse
from pydantic import BaseModel, ConfigDict, Field, ValidationError
from python_multipart.exceptions import FormParserError
from python_multipart.multipart import parse_options_header

from panopockets.common.crypto import generate_csprng_hex, sha256_hex
from panopockets.common.models import (
    ActionApprovalDecision,
    AuthDomain,
    DatasetDiff,
    Environment,
    EscalationEvent,
    FreshnessStatus,
    HeartbeatAlert,
    OfflineMode,
    Principal,
    TaintSource,
    WorkfrontRecord,
)
from panopockets.common.tls import inject_corporate_tls
from panopockets.daemon.bundle_manager import (
    BundleManager,
    OfflineReadOnlyError,
    load_pinned_root_meta,
)
from panopockets.daemon.events.sse_bus import SSEBus
from panopockets.daemon.lifecycle import (
    DEFAULT_SOCKET_PATH,
    DaemonLifecycle,
    enforce_uds_socket_permissions,
)
from panopockets.daemon.storage.encrypted_db import StorageClosedError
from panopockets.daemon.storage.keystore import KeyEvictedError
from panopockets.daemon.storage.user_vault import (
    ActiveUserVault,
    StaleGenerationError,
    UserVaultManager,
    VaultLockedError,
)
from panopockets.ports.action_authorizer import ActionAuthorizer
from panopockets.ports.automation_auth import AutomationAuthProvider
from panopockets.ports.identity import IdentityProvider

logger = logging.getLogger(__name__)

LOOPBACK_HOSTS: frozenset[str] = frozenset({"127.0.0.1", "localhost", "::1"})
FORBIDDEN_QUERY_PARAMS: frozenset[str] = frozenset(
    {"token", "access_token", "bearer", "ipc_token", "auth", "api_key"}
)
DEFAULT_ALLOWED_ORIGINS: frozenset[str] = frozenset(
    {
        "http://127.0.0.1:5173",
        "http://localhost:5173",
        "http://[::1]:5173",
    }
)
MAX_ATTACHMENT_BYTES = 10 * 1024 * 1024  # 10 MiB hard cap (PLAN.md §8.2)
MAX_MULTIPART_OVERHEAD_BYTES = 64 * 1024  # 64 KiB framing/header/field overhead cap
MAX_MULTIPART_TOTAL_BYTES = MAX_ATTACHMENT_BYTES + MAX_MULTIPART_OVERHEAD_BYTES
MAX_MULTIPART_PART_HEADERS_BYTES = 16 * 1024
MAX_MULTIPART_FIELD_BYTES = 4 * 1024
MAX_MULTIPART_PARTS = 8
MAX_MULTIPART_FILES = 1
MAX_JSON_ATTACHMENT_BODY_BYTES = (
    ((MAX_ATTACHMENT_BYTES + 2) // 3) * 4 + MAX_MULTIPART_OVERHEAD_BYTES
)
_FORBIDDEN_HOME_SUBDIRS: tuple[str, ...] = ("documents", "desktop", "downloads")
_IPV6_HOST_RE = re.compile(r"^\[([^\]]+)\](?::(\d+))?$")


class LocalRuntimeUnavailableError(RuntimeError):
    """Raised when no valid signed local agent runtime is available (fail-closed)."""


class _AttachmentTooLargeError(Exception):
    """Raised when an attachment payload or multipart framing exceeds configured bounds."""


class _AttachmentMalformedError(Exception):
    """Raised when a multipart or JSON attachment upload is malformed or incomplete."""


def _zero_and_clear(buf: bytearray | None) -> None:
    if buf is None:
        return
    if buf:
        buf[:] = b"\x00" * len(buf)
        buf.clear()


def _decode_multipart_text(raw: bytes | bytearray) -> str:
    try:
        return bytes(raw).decode("utf-8")
    except UnicodeDecodeError:
        return bytes(raw).decode("latin-1")


async def _parse_multipart_attachment_in_memory(
    request: Request,
) -> tuple[str, str, str, bytearray]:
    """Stream-parse a multipart attachment strictly in memory (zero disk spooling).

    Enforces:
    - File payload <= MAX_ATTACHMENT_BYTES (10 MiB)
    - Multipart framing/header/field overhead <= MAX_MULTIPART_OVERHEAD_BYTES (64 KiB)
    - Total raw body <= MAX_MULTIPART_TOTAL_BYTES (10 MiB + 64 KiB)
    - Bounded part count, file count, header size, and non-file field size
    - Full stream/buffer cleanup on success, error, or cancellation
    """
    try:
        content_type_raw = request.headers.get("content-type", "").encode("latin-1")
    except UnicodeEncodeError as exc:
        raise _AttachmentMalformedError("Invalid Content-Type header") from exc

    media_type, params = parse_options_header(content_type_raw)
    if media_type.lower() != b"multipart/form-data":
        raise _AttachmentMalformedError("Expected multipart/form-data Content-Type")
    boundary = params.get(b"boundary")
    if not boundary:
        raise _AttachmentMalformedError("Missing multipart boundary")

    raw_cl = request.headers.get("content-length")
    if raw_cl is not None:
        try:
            declared_len = int(raw_cl)
        except ValueError as exc:
            raise _AttachmentMalformedError("Invalid Content-Length header") from exc
        if declared_len < 0:
            raise _AttachmentMalformedError("Invalid Content-Length header")
        if declared_len > MAX_MULTIPART_TOTAL_BYTES:
            raise _AttachmentTooLargeError("Attachment upload exceeds 10 MiB limit")

    part_count = 0
    file_count = 0
    in_part = False
    saw_end = False
    cur_header_bytes = 0
    cur_header_name = bytearray()
    cur_header_value = bytearray()
    cur_disposition: bytes | None = None
    cur_content_type: bytes | None = None
    cur_field_name = ""
    cur_is_file = False
    cur_field_buf = bytearray()
    file_buf = bytearray()
    file_present = False
    file_name = ""
    file_mime = "application/octet-stream"
    fields: dict[str, str] = {}
    total_bytes = 0

    def on_part_begin() -> None:
        nonlocal part_count, in_part, cur_header_bytes, cur_disposition
        nonlocal cur_content_type, cur_field_name, cur_is_file
        part_count += 1
        if part_count > MAX_MULTIPART_PARTS:
            raise _AttachmentMalformedError("Too many multipart parts")
        in_part = True
        cur_header_bytes = 0
        cur_disposition = None
        cur_content_type = None
        cur_field_name = ""
        cur_is_file = False
        _zero_and_clear(cur_header_name)
        _zero_and_clear(cur_header_value)
        _zero_and_clear(cur_field_buf)

    def on_header_field(data: bytes, start: int, end: int) -> None:
        nonlocal cur_header_bytes
        cur_header_bytes += end - start
        if cur_header_bytes > MAX_MULTIPART_PART_HEADERS_BYTES:
            raise _AttachmentMalformedError("Multipart part headers exceed limit")
        cur_header_name.extend(data[start:end])

    def on_header_value(data: bytes, start: int, end: int) -> None:
        nonlocal cur_header_bytes
        cur_header_bytes += end - start
        if cur_header_bytes > MAX_MULTIPART_PART_HEADERS_BYTES:
            raise _AttachmentMalformedError("Multipart part headers exceed limit")
        cur_header_value.extend(data[start:end])

    def on_header_end() -> None:
        nonlocal cur_disposition, cur_content_type
        hdr_name = bytes(cur_header_name).lower()
        hdr_val = bytes(cur_header_value)
        if hdr_name == b"content-disposition":
            cur_disposition = hdr_val
        elif hdr_name == b"content-type":
            cur_content_type = hdr_val
        cur_header_name.clear()
        cur_header_value.clear()

    def on_headers_finished() -> None:
        nonlocal file_count, cur_field_name, cur_is_file, file_present, file_name, file_mime
        if cur_disposition is None:
            raise _AttachmentMalformedError("Missing Content-Disposition header")
        disp_type, options = parse_options_header(cur_disposition)
        if disp_type.lower() != b"form-data" or b"name" not in options:
            raise _AttachmentMalformedError('Content-Disposition must be form-data with "name"')
        cur_field_name = _decode_multipart_text(options[b"name"])
        if b"filename" in options:
            file_count += 1
            if file_count > MAX_MULTIPART_FILES:
                raise _AttachmentMalformedError("Only one file part is permitted per upload")
            if cur_field_name != "file":
                raise _AttachmentMalformedError("File part must use form field name 'file'")
            cur_is_file = True
            file_present = True
            file_name = _decode_multipart_text(options[b"filename"])
            if cur_content_type:
                ct_decoded = _decode_multipart_text(cur_content_type).strip()
                if ct_decoded:
                    file_mime = ct_decoded
        else:
            cur_is_file = False

    def on_part_data(data: bytes, start: int, end: int) -> None:
        chunk_len = end - start
        if cur_is_file:
            if len(file_buf) + chunk_len > MAX_ATTACHMENT_BYTES:
                raise _AttachmentTooLargeError("Attachment exceeds 10 MiB limit")
            file_buf.extend(data[start:end])
        else:
            if len(cur_field_buf) + chunk_len > MAX_MULTIPART_FIELD_BYTES:
                raise _AttachmentTooLargeError("Multipart form field exceeds size limit")
            cur_field_buf.extend(data[start:end])

    def on_part_end() -> None:
        nonlocal in_part
        in_part = False
        if not cur_is_file:
            fields[cur_field_name] = _decode_multipart_text(cur_field_buf)
            _zero_and_clear(cur_field_buf)

    def on_end() -> None:
        nonlocal saw_end
        saw_end = True

    callbacks: Any = {
        "on_part_begin": on_part_begin,
        "on_part_data": on_part_data,
        "on_part_end": on_part_end,
        "on_header_field": on_header_field,
        "on_header_value": on_header_value,
        "on_header_end": on_header_end,
        "on_headers_finished": on_headers_finished,
        "on_end": on_end,
    }

    stream = request.stream()
    succeeded = False
    try:
        parser = python_multipart.MultipartParser(
            boundary,
            callbacks,
            max_header_count=16,
            max_header_size=4096,
        )
        async for chunk in stream:
            if not chunk:
                continue
            total_bytes += len(chunk)
            if total_bytes > MAX_MULTIPART_TOTAL_BYTES:
                raise _AttachmentTooLargeError("Attachment upload exceeds 10 MiB limit")
            parser.write(chunk)
            if (total_bytes - len(file_buf)) > MAX_MULTIPART_OVERHEAD_BYTES:
                raise _AttachmentTooLargeError("Multipart framing overhead exceeds limit")
        parser.finalize()
        if not saw_end or in_part:
            raise _AttachmentMalformedError("Malformed or truncated multipart upload")
        if (total_bytes - len(file_buf)) > MAX_MULTIPART_OVERHEAD_BYTES:
            raise _AttachmentTooLargeError("Multipart framing overhead exceeds limit")
        thread_id = fields.get("thread_id", "").strip()
        safe_name = Path(file_name.replace("\\", "/")).name if file_name else ""
        if (
            not file_present
            or not thread_id
            or not safe_name
            or safe_name in (".", "..")
            or "\x00" in safe_name
            or len(safe_name) > 255
        ):
            raise _AttachmentMalformedError("file and thread_id are required")
        succeeded = True
        return thread_id, safe_name, file_mime, file_buf
    except FormParserError as exc:
        raise _AttachmentMalformedError(f"Malformed multipart upload: {exc}") from exc
    finally:
        with contextlib.suppress(Exception):
            await stream.aclose()
        _zero_and_clear(cur_header_name)
        _zero_and_clear(cur_header_value)
        _zero_and_clear(cur_field_buf)
        if not succeeded:
            _zero_and_clear(file_buf)


async def _parse_json_attachment_in_memory(
    request: Request,
) -> tuple[str, str, str, bytearray]:
    """Stream-parse a base64 JSON attachment strictly in memory with hard size bounds."""
    raw_cl = request.headers.get("content-length")
    if raw_cl is not None:
        try:
            declared_len = int(raw_cl)
        except ValueError as exc:
            raise _AttachmentMalformedError("Invalid Content-Length header") from exc
        if declared_len < 0:
            raise _AttachmentMalformedError("Invalid Content-Length header")
        if declared_len > MAX_JSON_ATTACHMENT_BODY_BYTES:
            raise _AttachmentTooLargeError("Attachment upload exceeds 10 MiB limit")

    body_buf = bytearray()
    decoded_buf = bytearray()
    stream = request.stream()
    succeeded = False
    try:
        async for chunk in stream:
            if not chunk:
                continue
            if len(body_buf) + len(chunk) > MAX_JSON_ATTACHMENT_BODY_BYTES:
                raise _AttachmentTooLargeError("Attachment upload exceeds 10 MiB limit")
            body_buf.extend(chunk)
        try:
            payload = json.loads(body_buf.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise _AttachmentMalformedError(f"Malformed JSON attachment payload: {exc}") from exc
        try:
            parsed = _AttachmentJsonRequest.model_validate(payload)
        except ValidationError as exc:
            raise _AttachmentMalformedError(f"Invalid attachment JSON fields: {exc}") from exc
        try:
            raw_decoded = base64.b64decode(parsed.content_b64.encode("ascii"), validate=True)
        except (UnicodeEncodeError, binascii.Error, ValueError) as exc:
            raise _AttachmentMalformedError("Invalid base64 content_b64") from exc
        if len(raw_decoded) > MAX_ATTACHMENT_BYTES:
            raise _AttachmentTooLargeError("Attachment exceeds 10 MiB limit")
        safe_name = Path(parsed.filename.replace("\\", "/")).name
        if not safe_name or safe_name in (".", "..") or "\x00" in safe_name:
            raise _AttachmentMalformedError("Invalid attachment filename")
        decoded_buf.extend(raw_decoded)
        succeeded = True
        return parsed.thread_id.strip(), safe_name, parsed.mime_type, decoded_buf
    finally:
        with contextlib.suppress(Exception):
            await stream.aclose()
        _zero_and_clear(body_buf)
        if not succeeded:
            _zero_and_clear(decoded_buf)


def _extract_hostname(host_header: str) -> str:
    value = host_header.strip().lower()
    if not value:
        return ""
    if value.startswith("["):
        match = _IPV6_HOST_RE.match(value)
        return match.group(1) if match else ""
    if value.count(":") > 1:
        return value
    return value.split(":", 1)[0]


def _normalize_origin(origin: str) -> str | None:
    cleaned = origin.strip()
    if not cleaned or cleaned.lower() == "null":
        return None
    parsed = urlsplit(cleaned)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        return None
    if parsed.path not in {"", "/"} or parsed.query or parsed.fragment:
        return None
    return f"{parsed.scheme.lower()}://{parsed.netloc.lower()}"


def _resolve_allowed_origins(explicit: frozenset[str] | None) -> frozenset[str]:
    origins = set(DEFAULT_ALLOWED_ORIGINS if explicit is None else explicit)
    env_raw = os.environ.get("PANOPOCKETS_ALLOWED_ORIGINS", "")
    for item in env_raw.split(","):
        norm = _normalize_origin(item)
        if norm:
            origins.add(norm)
    return frozenset(origins)


def _resolve_ipc_token(explicit: str | None) -> str:
    if explicit is not None and explicit.strip():
        return explicit.strip()
    env_tok = os.environ.get("PANOPOCKETS_IPC_TOKEN", "").strip()
    if env_tok:
        return env_tok
    # Ephemeral per-boot 256-bit CSPRNG token kept strictly in memory.
    return generate_csprng_hex(32)


def _is_forbidden_ambient_mount(target_path: Path) -> bool:
    home = Path.home().resolve()
    try:
        rel = target_path.relative_to(home)
    except ValueError:
        return False
    if not rel.parts:
        # Reject selecting raw home directory directly.
        return True
    return rel.parts[0].lower() in _FORBIDDEN_HOME_SUBDIRS


async def _maybe_await(value: Any) -> Any:
    if inspect.isawaitable(value):
        return await value
    return value


@dataclass
class DaemonServices:
    """Dependency container wiring daemon subsystems behind hexagonal ports."""

    bundle_manager: BundleManager | None = None
    vault_manager: UserVaultManager | None = None
    sse_bus: SSEBus = field(default_factory=SSEBus)
    lifecycle: DaemonLifecycle | None = None
    identity_provider: IdentityProvider | None = None
    automation_auth: AutomationAuthProvider | None = None
    action_authorizer: ActionAuthorizer | None = None
    sync_poller: Any | None = None
    heartbeat: Any | None = None
    orchestrator: Any | None = None
    escalation_bridge: Any | None = None
    file_broker: Any | None = None
    workiq_provider: Any | None = None
    environment: Environment = Environment.SANDBOX
    auto_poll_enabled: bool = True
    poll_tick_interval_seconds: float = 5.0
    control_plane_refresh_interval_seconds: float = 60.0
    ipc_token: str | None = None
    allowed_origins: frozenset[str] | None = None
    startup_hooks: list[Callable[[], Any]] = field(default_factory=list)
    shutdown_hooks: list[Callable[[], Any]] = field(default_factory=list)


# ---------------------------------------------------------------------------
# Request Schemas (strict extra="forbid")
# ---------------------------------------------------------------------------


class _LoginRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    persona_hint: str | None = None


class _SwitchRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    persona_hint: str = Field(min_length=1)


class _CreateThreadRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    title: str = "New Conversation"


class _SendMessageRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    text: str = Field(min_length=1, max_length=32768)
    attachment_ids: list[str] = Field(default_factory=list)


class _ActionDecisionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    csprng_nonce: str = Field(min_length=32)
    params_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    approved: bool
    comment: str = ""


class _EscalationDecisionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    csprng_nonce: str = Field(min_length=32)
    payload_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    approved: bool


class _WorkspaceSelectRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    path: str | None = None


class _AttachmentJsonRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    thread_id: str = Field(min_length=1)
    filename: str = Field(min_length=1, max_length=255)
    content_b64: str
    mime_type: str = "application/octet-stream"


# ---------------------------------------------------------------------------
# App Factory
# ---------------------------------------------------------------------------


def create_daemon_app(
    services: DaemonServices | None = None,
    *,
    allowed_hosts: frozenset[str] = LOOPBACK_HOSTS,
) -> FastAPI:
    """Create the locked PanoPockets FastAPI daemon app."""
    inject_corporate_tls()
    svc = services or DaemonServices()
    expected_token = _resolve_ipc_token(svc.ipc_token)
    allowed_origins = _resolve_allowed_origins(svc.allowed_origins)

    # Lightweight in-memory fallback stores for threads/attachments/alerts when
    # optional Phase 4/5 adapters are not wired into the daemon.
    threads_store: dict[str, dict[str, Any]] = {}
    messages_store: dict[str, list[dict[str, Any]]] = {}
    attachments_store: dict[str, dict[str, Any]] = {}
    fallback_alerts: list[dict[str, Any]] = []
    workspace_state: dict[str, Any] = {"active": None}
    current_principal_ref: dict[str, Principal | None] = {"principal": None}
    fallback_gen_ref: dict[str, int] = {"gen": 0}
    session_lock = asyncio.Lock()
    sync_wakeup_event = asyncio.Event()
    stop_bg_event = asyncio.Event()
    bg_tasks: list[asyncio.Task[Any]] = []

    def _active_vault() -> ActiveUserVault | None:
        if svc.vault_manager is None or not svc.vault_manager.is_unlocked:
            return None
        try:
            return svc.vault_manager.get_active_vault()
        except VaultLockedError:
            return None

    def _is_offline_ro() -> bool:
        if svc.bundle_manager is None:
            return False
        return svc.bundle_manager.check_offline_lease() == OfflineMode.READ_ONLY_OFFLINE

    async def _stop_workiq() -> None:
        if svc.workiq_provider is not None and hasattr(svc.workiq_provider, "stop"):
            try:
                await _maybe_await(svc.workiq_provider.stop())
            except Exception as exc:
                logger.warning("Failed to stop Work IQ provider cleanly: %s", exc)

    async def _bind_workiq_persona(principal: Principal, *, had_prior_session: bool) -> None:
        if svc.workiq_provider is None:
            return
        if svc.environment != Environment.SANDBOX:
            if had_prior_session:
                await _stop_workiq()
            return
        if not hasattr(svc.workiq_provider, "set_sandbox_persona"):
            if had_prior_session:
                await _stop_workiq()
            return
        from panopockets.sandbox.synthetic_data import resolve_synthetic_persona_key

        persona_key = resolve_synthetic_persona_key(principal)
        current_persona = getattr(svc.workiq_provider, "_extra_env", {}).get(
            "WORKIQ_SANDBOX_PERSONA"
        )
        if not had_prior_session and (
            current_persona == persona_key
            or (current_persona is None and persona_key == "alex.rivera")
        ):
            return
        await _maybe_await(svc.workiq_provider.set_sandbox_persona(persona_key))

    async def _revoke_principal_tokens_best_effort(pid: str) -> None:
        if svc.automation_auth is None:
            return
        try:
            await svc.automation_auth.revoke_principal_tokens(pid)
        except Exception as exc:
            logger.warning("Remote token revocation failed for %s: %s", pid, exc)
            if hasattr(svc.automation_auth, "evict_principal"):
                with contextlib.suppress(Exception):
                    await _maybe_await(svc.automation_auth.evict_principal(pid))

    async def _run_wake_recovery() -> None:
        if svc.bundle_manager is not None:
            if svc.bundle_manager.has_provider:
                await svc.bundle_manager.refresh_from_provider()
            else:
                svc.bundle_manager.check_offline_lease()
        if _is_offline_ro():
            return
        vault = _active_vault()
        if vault is None or svc.sync_poller is None:
            return
        try:
            if hasattr(svc.sync_poller, "on_wake"):
                await _maybe_await(
                    svc.sync_poller.on_wake(
                        principal_id=vault.opaque_principal_id,
                        session_generation=vault.session_generation,
                    )
                )
            elif hasattr(svc.sync_poller, "run_due_sync"):
                await _maybe_await(
                    svc.sync_poller.run_due_sync(
                        principal_id=vault.opaque_principal_id,
                        session_generation=vault.session_generation,
                    )
                )
        except (StaleGenerationError, VaultLockedError, StorageClosedError, KeyEvictedError):
            return
        except Exception as exc:
            logger.warning("Wake sync recovery failed: %s", exc)

    async def _control_plane_refresh_loop() -> None:
        interval = max(0.05, float(svc.control_plane_refresh_interval_seconds))
        while not stop_bg_event.is_set():
            try:
                await asyncio.wait_for(stop_bg_event.wait(), timeout=interval)
                break
            except TimeoutError:
                pass
            if svc.bundle_manager is None:
                continue
            try:
                if svc.bundle_manager.has_provider:
                    await svc.bundle_manager.refresh_from_provider()
                else:
                    svc.bundle_manager.check_offline_lease()
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                logger.warning("Background control-plane refresh failed: %s", exc)

    async def _auto_poll_loop() -> None:
        interval = max(0.05, float(svc.poll_tick_interval_seconds))
        while not stop_bg_event.is_set():
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(sync_wakeup_event.wait(), timeout=interval)
            sync_wakeup_event.clear()
            if stop_bg_event.is_set():
                break
            if svc.lifecycle is not None and svc.lifecycle.sleep_wake.check_clock_jump():
                await svc.lifecycle.sleep_wake.notify_wake()
                continue
            if _is_offline_ro():
                continue
            vault = _active_vault()
            if vault is None or svc.sync_poller is None:
                continue
            try:
                if hasattr(svc.sync_poller, "run_due_sync"):
                    await _maybe_await(
                        svc.sync_poller.run_due_sync(
                            principal_id=vault.opaque_principal_id,
                            session_generation=vault.session_generation,
                        )
                    )
            except asyncio.CancelledError:
                raise
            except (StaleGenerationError, VaultLockedError, StorageClosedError, KeyEvictedError):
                continue
            except Exception as exc:
                logger.warning("Background Workfront poll tick failed: %s", exc)

    @asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        stop_bg_event.clear()
        sync_wakeup_event.clear()
        if svc.lifecycle is not None:
            svc.lifecycle.startup(acquire_lock=False)
            svc.lifecycle.sleep_wake.register_callback(_run_wake_recovery)

        if svc.bundle_manager is not None:
            if svc.bundle_manager.has_provider:
                await svc.bundle_manager.refresh_from_provider()
            else:
                svc.bundle_manager.check_offline_lease()

        for hook in svc.startup_hooks:
            await _maybe_await(hook())

        bg_tasks.clear()
        if svc.bundle_manager is not None:
            cp_task = asyncio.create_task(
                _control_plane_refresh_loop(),
                name="panopockets-control-plane-refresh",
            )
            bg_tasks.append(cp_task)
            if svc.lifecycle is not None:
                svc.lifecycle.track_task(cp_task)

        if svc.sync_poller is not None and svc.auto_poll_enabled:
            poll_task = asyncio.create_task(
                _auto_poll_loop(),
                name="panopockets-workfront-poller",
            )
            bg_tasks.append(poll_task)
            if svc.lifecycle is not None:
                svc.lifecycle.track_task(poll_task)

        try:
            yield
        finally:
            stop_bg_event.set()
            sync_wakeup_event.set()
            for task in list(bg_tasks):
                task.cancel()
            if bg_tasks:
                await asyncio.gather(*list(bg_tasks), return_exceptions=True)
            bg_tasks.clear()

            async with session_lock:
                if svc.sync_poller is not None and hasattr(svc.sync_poller, "invalidate_session"):
                    svc.sync_poller.invalidate_session()
                if svc.orchestrator is not None and hasattr(svc.orchestrator, "unbind_vault"):
                    svc.orchestrator.unbind_vault()
                for hook in reversed(svc.shutdown_hooks):
                    try:
                        await _maybe_await(hook())
                    except Exception as exc:
                        logger.warning("Daemon shutdown hook failed: %s", exc)
                svc.sse_bus.close_all()
                if svc.vault_manager is not None and svc.vault_manager.is_unlocked:
                    await svc.vault_manager.lock()
            if svc.lifecycle is not None:
                await svc.lifecycle.shutdown()

    app = FastAPI(
        title="PanoPockets Local Daemon",
        version="0.1.0",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
        lifespan=lifespan,
    )
    app.state.services = svc

    # ------------------------------------------------------------------
    # Security Middleware (Host, Origin, Forbidden Query Tokens, Headers)
    # ------------------------------------------------------------------

    @app.middleware("http")
    async def security_middleware(request: Request, call_next: Any) -> Response:
        # 1. Reject any bearer/IPC token passed in URL query string unconditionally.
        for param in request.query_params:
            if param.lower() in FORBIDDEN_QUERY_PARAMS:
                return JSONResponse(
                    status_code=401,
                    content={"detail": "Tokens are strictly forbidden in URL query strings"},
                )

        # 2. Strict loopback Host header allowlist (DNS-rebinding defense).
        host_header = request.headers.get("host", "")
        hostname = _extract_hostname(host_header)
        if hostname not in allowed_hosts:
            return JSONResponse(
                status_code=403,
                content={"detail": f"Disallowed Host header: {host_header!r}"},
            )

        # 3. Strict Origin allowlist (cross-origin browser CSRF defense).
        origin_header = request.headers.get("origin")
        if origin_header is not None:
            norm_origin = _normalize_origin(origin_header)
            if norm_origin is None or norm_origin not in allowed_origins:
                return JSONResponse(
                    status_code=403,
                    content={"detail": f"Disallowed Origin header: {origin_header!r}"},
                )

        response: Response = await call_next(request)
        response.headers["Cache-Control"] = "no-store"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["X-Frame-Options"] = "DENY"
        return response

    async def require_ipc_auth(request: Request) -> None:
        auth_header = request.headers.get("authorization", "")
        if not auth_header.startswith("Bearer "):
            raise HTTPException(status_code=401, detail="Missing Authorization: Bearer token")
        provided = auth_header[7:].strip()
        if not provided or not hmac.compare_digest(provided.encode(), expected_token.encode()):
            raise HTTPException(status_code=401, detail="Invalid IPC bearer token")

    def _current_generation() -> int:
        if svc.vault_manager is not None:
            return svc.vault_manager.current_generation
        return fallback_gen_ref["gen"]

    def _bump_fallback_generation() -> int:
        fallback_gen_ref["gen"] += 1
        return fallback_gen_ref["gen"]

    def _assert_online(operation: str) -> None:
        if svc.bundle_manager is None:
            return
        try:
            svc.bundle_manager.assert_online_for_action(operation)
        except OfflineReadOnlyError as exc:
            raise HTTPException(status_code=503, detail=str(exc)) from exc

    def _default_auth_bindings(authenticated: bool) -> list[dict[str, Any]]:
        return [
            {
                "domain": domain.value,
                "authenticated": authenticated,
                "identity_summary": "" if not authenticated else "bound",
            }
            for domain in AuthDomain
        ]

    # ------------------------------------------------------------------
    # Liveness & Status
    # ------------------------------------------------------------------

    @app.get("/health")
    async def health() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/api/v1/status", dependencies=[Depends(require_ipc_auth)])
    async def get_status() -> dict[str, Any]:
        vault = _active_vault()
        offline_ro = _is_offline_ro()
        signed_out = vault is None and current_principal_ref["principal"] is None
        locked = vault is None and not signed_out

        if offline_ro:
            state = "read_only_offline"
        elif vault is not None:
            state = "online"
        elif locked:
            state = "locked"
        else:
            state = "signed_out"

        bundle_summary = (
            svc.bundle_manager.get_status_summary()
            if svc.bundle_manager is not None
            else {
                "bundle_version": None,
                "root_version": None,
                "offline_mode": OfflineMode.ONLINE.value,
                "read_only_offline": False,
                "offline_reason": None,
            }
        )
        sync_summary: dict[str, Any] = {
            "last_verified_sync_at": None,
            "upstream_freshness": "offline" if offline_ro else "unknown",
        }
        if svc.sync_poller is not None and hasattr(svc.sync_poller, "get_freshness_summary"):
            fresh = await _maybe_await(svc.sync_poller.get_freshness_summary())
            if isinstance(fresh, dict):
                sync_summary.update(fresh)

        unread_alerts = await _count_unread_alerts()
        runtime_summary = (
            svc.orchestrator.get_runtime_status()
            if svc.orchestrator is not None and hasattr(svc.orchestrator, "get_runtime_status")
            else None
        )
        workiq_enabled = (
            bool(svc.orchestrator.has_workiq)
            if svc.orchestrator is not None and hasattr(svc.orchestrator, "has_workiq")
            else (svc.workiq_provider is not None)
        )
        return {
            "state": state,
            "status": state,
            "read_only_offline": offline_ro,
            "locked": locked,
            "signed_out": signed_out,
            "session_generation": _current_generation(),
            "last_verified_sync_at": sync_summary.get("last_verified_sync_at"),
            "upstream_freshness": sync_summary.get("upstream_freshness"),
            "unread_alerts": unread_alerts,
            "bundle": bundle_summary,
            "sync": sync_summary,
            "runtime": runtime_summary,
            "workiq_enabled": workiq_enabled,
            "session": {
                "authenticated": vault is not None,
                "principal_label": (
                    vault.principal.display_name or vault.opaque_principal_id
                    if vault is not None
                    else None
                ),
            },
            "allowed_link_origins": (
                svc.bundle_manager.get_allowed_link_origins()
                if svc.bundle_manager is not None
                else ["http://127.0.0.1"]
            ),
        }

    # ------------------------------------------------------------------
    # Authentication & Vault Session Lifecycle
    # ------------------------------------------------------------------

    async def _do_lock() -> dict[str, Any]:
        async with session_lock:
            if svc.sync_poller is not None and hasattr(svc.sync_poller, "invalidate_session"):
                svc.sync_poller.invalidate_session()
            if svc.orchestrator is not None and hasattr(svc.orchestrator, "unbind_vault"):
                svc.orchestrator.unbind_vault()
            await _stop_workiq()
            if svc.vault_manager is not None:
                await svc.vault_manager.lock()
                new_gen = svc.vault_manager.current_generation
            else:
                new_gen = _bump_fallback_generation()
            svc.sse_bus.invalidate_generation(new_gen)
            svc.sse_bus.publish(
                "session.updated",
                {"state": "locked"},
                session_generation=new_gen,
            )
            return {"ok": True, "state": "locked", "session_generation": new_gen}

    async def _teardown_active_session_locked(
        *,
        old_pid: str | None,
        clear_heartbeat: bool,
        revoke_tokens: bool,
        clear_principal: bool,
        sign_out_idp: bool,
        lock_vault: bool,
    ) -> int:
        if svc.sync_poller is not None and hasattr(svc.sync_poller, "invalidate_session"):
            svc.sync_poller.invalidate_session()
        if svc.orchestrator is not None and hasattr(svc.orchestrator, "unbind_vault"):
            svc.orchestrator.unbind_vault()
        if svc.file_broker is not None:
            if hasattr(svc.file_broker, "clear_session"):
                await _maybe_await(svc.file_broker.clear_session())
            elif hasattr(svc.file_broker, "clear_workspace"):
                await _maybe_await(svc.file_broker.clear_workspace())
        await _stop_workiq()
        if clear_heartbeat and svc.heartbeat is not None and hasattr(svc.heartbeat, "clear_principal") and old_pid:
            svc.heartbeat.clear_principal(old_pid)

        new_gen = _current_generation()
        if lock_vault:
            if svc.vault_manager is not None:
                await svc.vault_manager.lock()
                new_gen = svc.vault_manager.current_generation
            else:
                new_gen = _bump_fallback_generation()

        threads_store.clear()
        messages_store.clear()
        attachments_store.clear()
        fallback_alerts.clear()
        workspace_state["active"] = None
        if clear_principal:
            current_principal_ref["principal"] = None

        if revoke_tokens and old_pid:
            await _revoke_principal_tokens_best_effort(old_pid)
        if sign_out_idp and old_pid and svc.identity_provider is not None:
            await svc.identity_provider.sign_out(old_pid)
        return new_gen

    async def _do_logout() -> dict[str, Any]:
        async with session_lock:
            principal = current_principal_ref["principal"]
            vault = _active_vault()
            pid = (
                vault.opaque_principal_id
                if vault is not None
                else (principal.opaque_id if principal else None)
            )
            new_gen = await _teardown_active_session_locked(
                old_pid=pid,
                clear_heartbeat=True,
                revoke_tokens=True,
                clear_principal=True,
                sign_out_idp=True,
                lock_vault=True,
            )
            svc.sse_bus.invalidate_generation(new_gen)
            svc.sse_bus.publish(
                "session.updated",
                {"state": "signed_out"},
                session_generation=new_gen,
            )
            return {"ok": True, "state": "signed_out", "session_generation": new_gen}

    @app.get("/api/v1/auth/identities", dependencies=[Depends(require_ipc_auth)])
    async def get_identities() -> dict[str, Any]:
        vault = _active_vault()
        principal = vault.principal if vault is not None else current_principal_ref["principal"]
        if principal is not None and svc.identity_provider is not None:
            bindings = await svc.identity_provider.verify_bound_identities(principal)
            return {
                "authenticated": vault is not None,
                "principal": {
                    "opaque_id": principal.opaque_id,
                    "display_name": principal.display_name,
                    "email": principal.email,
                },
                "bindings": [b.model_dump(mode="json") for b in bindings.values()],
            }
        return {
            "authenticated": vault is not None,
            "principal": None,
            "bindings": _default_auth_bindings(False),
        }

    @app.post("/api/v1/auth/login", dependencies=[Depends(require_ipc_auth)])
    async def auth_login(body: _LoginRequest) -> dict[str, Any]:
        if svc.identity_provider is None:
            raise HTTPException(status_code=501, detail="IdentityProvider not configured")
        async with session_lock:
            old_vault = _active_vault()
            old_principal = current_principal_ref["principal"]
            old_pid = (
                old_vault.opaque_principal_id
                if old_vault is not None
                else (old_principal.opaque_id if old_principal else None)
            )
            try:
                principal = await svc.identity_provider.authenticate(persona_hint=body.persona_hint)
            except ValueError as exc:
                raise HTTPException(status_code=400, detail=str(exc)) from exc

            had_prior_session = old_vault is not None or old_pid is not None
            switching_user = bool(old_pid and old_pid != principal.opaque_id)

            if had_prior_session or threads_store or messages_store or attachments_store or workspace_state["active"]:
                await _teardown_active_session_locked(
                    old_pid=old_pid,
                    clear_heartbeat=False,
                    revoke_tokens=switching_user,
                    clear_principal=False,
                    sign_out_idp=False,
                    lock_vault=old_vault is not None,
                )

            current_principal_ref["principal"] = principal
            if svc.vault_manager is not None:
                vault = await svc.vault_manager.unlock(principal)
                gen = vault.session_generation
                pid = vault.opaque_principal_id
                if svc.orchestrator is not None and hasattr(svc.orchestrator, "bind_vault"):
                    svc.orchestrator.bind_vault(vault)
            else:
                gen = _bump_fallback_generation()
                pid = principal.opaque_id

            await _bind_workiq_persona(principal, had_prior_session=had_prior_session)
            if svc.sync_poller is not None and hasattr(svc.sync_poller, "set_active_session"):
                svc.sync_poller.set_active_session(pid, gen)
            svc.sse_bus.invalidate_generation(gen)
            svc.sse_bus.publish(
                "session.updated",
                {"state": "online", "principal_id": pid},
                principal_id=pid,
                session_generation=gen,
            )
            sync_wakeup_event.set()
            return {
                "ok": True,
                "principal_id": pid,
                "display_name": principal.display_name,
                "session_generation": gen,
            }

    @app.post("/api/v1/auth/logout", dependencies=[Depends(require_ipc_auth)])
    async def auth_logout() -> dict[str, Any]:
        return await _do_logout()

    @app.post("/api/v1/session/sign-out", dependencies=[Depends(require_ipc_auth)])
    async def tray_sign_out() -> dict[str, Any]:
        return await _do_logout()

    @app.post("/api/v1/auth/lock", dependencies=[Depends(require_ipc_auth)])
    async def auth_lock() -> dict[str, Any]:
        return await _do_lock()

    @app.post("/api/v1/session/lock", dependencies=[Depends(require_ipc_auth)])
    async def tray_lock() -> dict[str, Any]:
        return await _do_lock()

    @app.post("/api/v1/auth/switch", dependencies=[Depends(require_ipc_auth)])
    async def auth_switch(body: _SwitchRequest) -> dict[str, Any]:
        if svc.identity_provider is None:
            raise HTTPException(status_code=501, detail="IdentityProvider not configured")
        async with session_lock:
            old_vault = _active_vault()
            old_principal = current_principal_ref["principal"]
            old_pid = (
                old_vault.opaque_principal_id
                if old_vault is not None
                else (old_principal.opaque_id if old_principal else None)
            )
            try:
                new_principal = await svc.identity_provider.authenticate(
                    persona_hint=body.persona_hint
                )
            except ValueError as exc:
                raise HTTPException(status_code=400, detail=str(exc)) from exc

            switching_user = bool(old_pid and old_pid != new_principal.opaque_id)
            await _teardown_active_session_locked(
                old_pid=old_pid,
                clear_heartbeat=False,
                revoke_tokens=switching_user,
                clear_principal=False,
                sign_out_idp=False,
                lock_vault=False,
            )
            current_principal_ref["principal"] = new_principal

            if svc.vault_manager is not None:
                new_vault = await svc.vault_manager.switch_user(new_principal)
                new_gen = new_vault.session_generation
                new_pid = new_vault.opaque_principal_id
                if svc.orchestrator is not None and hasattr(svc.orchestrator, "bind_vault"):
                    svc.orchestrator.bind_vault(new_vault)
            else:
                new_gen = _bump_fallback_generation()
                new_pid = new_principal.opaque_id

            await _bind_workiq_persona(new_principal, had_prior_session=True)
            if svc.sync_poller is not None and hasattr(svc.sync_poller, "set_active_session"):
                svc.sync_poller.set_active_session(new_pid, new_gen)
            svc.sse_bus.invalidate_generation(new_gen)
            svc.sse_bus.publish(
                "session.updated",
                {"state": "online", "principal_id": new_pid},
                principal_id=new_pid,
                session_generation=new_gen,
            )
            sync_wakeup_event.set()
            return {
                "ok": True,
                "principal_id": new_pid,
                "display_name": new_principal.display_name,
                "session_generation": new_gen,
            }

    # ------------------------------------------------------------------
    # Sync, Alerts & Cached Encrypted Reads (work in read_only_offline)
    # ------------------------------------------------------------------

    @app.get("/api/v1/sync/status", dependencies=[Depends(require_ipc_auth)])
    async def sync_status() -> dict[str, Any]:
        if svc.sync_poller is not None and hasattr(svc.sync_poller, "get_freshness_summary"):
            summary = await _maybe_await(svc.sync_poller.get_freshness_summary())
            if isinstance(summary, dict):
                return summary
        return {
            "last_verified_sync_at": None,
            "upstream_freshness": "offline" if _is_offline_ro() else "idle",
            "datasets": {},
        }

    @app.post("/api/v1/sync/trigger", dependencies=[Depends(require_ipc_auth)])
    async def sync_trigger() -> dict[str, Any]:
        _assert_online("sync_trigger")
        vault = _active_vault()
        if vault is None:
            raise HTTPException(status_code=423, detail="Vault is locked or signed out")
        if svc.sync_poller is not None and hasattr(svc.sync_poller, "sync_all"):
            try:
                result = await _maybe_await(
                    svc.sync_poller.sync_all(
                        principal_id=vault.opaque_principal_id,
                        session_generation=vault.session_generation,
                    )
                )
            except StaleGenerationError as exc:
                raise HTTPException(status_code=409, detail=str(exc)) from exc
            except (VaultLockedError, StorageClosedError, KeyEvictedError) as exc:
                raise HTTPException(status_code=423, detail="Vault is locked or signed out") from exc
            if not isinstance(svc.sync_poller, _SyncPollerAdapter):
                svc.sse_bus.publish(
                    "freshness.updated",
                    {"last_verified_sync_at": datetime.now(UTC).isoformat()},
                    principal_id=vault.opaque_principal_id,
                    session_generation=vault.session_generation,
                )
            return {"ok": True, "result": result}
        return {"ok": True, "result": "no_sync_poller_configured"}

    async def _list_alerts(unread_only: bool) -> list[dict[str, Any]]:
        vault = _active_vault()
        if svc.vault_manager is not None and vault is None:
            return []
        if svc.heartbeat is not None and hasattr(svc.heartbeat, "list_alerts"):
            raw = await _maybe_await(
                svc.heartbeat.list_alerts(
                    principal_id=vault.opaque_principal_id if vault else None,
                    unread_only=unread_only,
                )
            )
            return [
                item.model_dump(mode="json") if hasattr(item, "model_dump") else dict(item)
                for item in raw
            ]
        return [
            a for a in fallback_alerts if (not unread_only or not a.get("acknowledged", False))
        ]

    async def _count_unread_alerts() -> int:
        return len(await _list_alerts(unread_only=True))

    @app.get("/api/v1/alerts", dependencies=[Depends(require_ipc_auth)])
    async def get_alerts(unread: bool = False) -> dict[str, Any]:
        alerts = await _list_alerts(unread_only=unread)
        return {"alerts": alerts, "count": len(alerts)}

    @app.post("/api/v1/alerts/{alert_id}/acknowledge", dependencies=[Depends(require_ipc_auth)])
    async def ack_alert(alert_id: str) -> dict[str, Any]:
        vault = _active_vault()
        if svc.vault_manager is not None and vault is None:
            raise HTTPException(status_code=423, detail="Vault is locked or signed out")
        if svc.heartbeat is not None and hasattr(svc.heartbeat, "acknowledge_alert"):
            ack_fn = svc.heartbeat.acknowledge_alert
            sig = inspect.signature(ack_fn)
            if "principal_id" in sig.parameters:
                ok = bool(
                    await _maybe_await(
                        ack_fn(
                            alert_id,
                            principal_id=vault.opaque_principal_id if vault else None,
                        )
                    )
                )
            else:
                ok = bool(await _maybe_await(ack_fn(alert_id)))
            if not ok:
                raise HTTPException(status_code=404, detail="Alert not found")
            return {"ok": True}
        for alert in fallback_alerts:
            if alert.get("alert_id") == alert_id:
                alert["acknowledged"] = True
                return {"ok": True}
        raise HTTPException(status_code=404, detail="Alert not found")

    @app.get(
        "/api/v1/datasets/{dataset_id}/records",
        dependencies=[Depends(require_ipc_auth)],
    )
    async def get_dataset_records(dataset_id: str, q: str | None = None, limit: int = 100) -> dict[str, Any]:
        # Cached encrypted reads remain available even in read_only_offline mode.
        vault = _active_vault()
        if vault is None:
            raise HTTPException(status_code=423, detail="Vault is locked or signed out")
        capped_limit = max(1, min(limit, 500))
        try:
            if q:
                hits = await vault.fts.asearch(q, dataset_id=dataset_id, limit=capped_limit)
                records = []
                for hit in hits:
                    rec = await vault.db.get_record(hit.dataset_id, hit.record_id)
                    if rec is not None:
                        records.append(rec.model_dump(mode="json"))
            else:
                items = await vault.db.list_records(dataset_id=dataset_id)
                records = [r.model_dump(mode="json") for r in items[:capped_limit]]
        except (VaultLockedError, StorageClosedError, KeyEvictedError) as exc:
            raise HTTPException(status_code=423, detail="Vault is locked or signed out") from exc
        except StaleGenerationError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        return {
            "dataset_id": dataset_id,
            "count": len(records),
            "read_only_offline": _is_offline_ro(),
            "records": records,
        }

    # ------------------------------------------------------------------
    # Threads & Chat Messages
    # ------------------------------------------------------------------

    @app.get("/api/v1/threads", dependencies=[Depends(require_ipc_auth)])
    async def list_threads() -> dict[str, Any]:
        vault = _active_vault()
        if vault is None:
            raise HTTPException(status_code=423, detail="Vault is locked or signed out")
        if svc.orchestrator is not None and hasattr(svc.orchestrator, "list_threads"):
            items = await _maybe_await(svc.orchestrator.list_threads(vault.opaque_principal_id))
            return {"threads": items}
        owned = [
            t for t in threads_store.values() if t.get("principal_id") == vault.opaque_principal_id
        ]
        return {"threads": owned}

    @app.post("/api/v1/threads", dependencies=[Depends(require_ipc_auth)])
    async def create_thread(body: _CreateThreadRequest) -> dict[str, Any]:
        vault = _active_vault()
        if vault is None:
            raise HTTPException(status_code=423, detail="Vault is locked or signed out")
        thread_id = f"thr-{generate_csprng_hex(16)[:16]}"
        thread = {
            "thread_id": thread_id,
            "principal_id": vault.opaque_principal_id,
            "session_generation": vault.session_generation,
            "title": body.title,
            "created_at": datetime.now(UTC).isoformat(),
        }
        threads_store[thread_id] = thread
        messages_store[thread_id] = []
        return {"thread": thread}

    @app.get(
        "/api/v1/threads/{thread_id}/messages",
        dependencies=[Depends(require_ipc_auth)],
    )
    async def get_thread_messages(thread_id: str) -> dict[str, Any]:
        vault = _active_vault()
        if vault is None:
            raise HTTPException(status_code=423, detail="Vault is locked or signed out")
        thread = threads_store.get(thread_id)
        if thread is not None and thread.get("principal_id") != vault.opaque_principal_id:
            raise HTTPException(status_code=404, detail="Thread not found")
        if svc.orchestrator is not None and hasattr(svc.orchestrator, "get_messages"):
            msgs = await _maybe_await(svc.orchestrator.get_messages(thread_id))
            return {"messages": msgs}
        return {"messages": messages_store.get(thread_id, [])}

    @app.post(
        "/api/v1/threads/{thread_id}/messages",
        dependencies=[Depends(require_ipc_auth)],
    )
    async def post_thread_message(thread_id: str, body: _SendMessageRequest) -> dict[str, Any]:
        # LLM turns & tool calls are blocked in read_only_offline mode.
        _assert_online("chat_turn")
        if svc.orchestrator is not None and hasattr(svc.orchestrator, "assert_runtime_available"):
            try:
                svc.orchestrator.assert_runtime_available()
            except LocalRuntimeUnavailableError as exc:
                raise HTTPException(status_code=503, detail=str(exc)) from exc
        vault = _active_vault()
        if vault is None:
            raise HTTPException(status_code=423, detail="Vault is locked or signed out")
        if thread_id not in threads_store:
            threads_store[thread_id] = {
                "thread_id": thread_id,
                "principal_id": vault.opaque_principal_id,
                "session_generation": vault.session_generation,
                "title": body.text[:48],
                "created_at": datetime.now(UTC).isoformat(),
            }
            messages_store[thread_id] = []
        elif threads_store[thread_id]["principal_id"] != vault.opaque_principal_id:
            raise HTTPException(status_code=404, detail="Thread not found")

        user_msg = {
            "message_id": f"msg-{generate_csprng_hex(16)[:16]}",
            "thread_id": thread_id,
            "role": "user",
            "text": body.text,
            "attachment_ids": list(body.attachment_ids),
            "created_at": datetime.now(UTC).isoformat(),
        }
        messages_store.setdefault(thread_id, []).append(user_msg)
        svc.sse_bus.publish(
            "message.created",
            {"thread_id": thread_id, "message": user_msg},
            principal_id=vault.opaque_principal_id,
            session_generation=vault.session_generation,
        )

        if svc.orchestrator is not None and hasattr(svc.orchestrator, "handle_message"):
            req_pid = vault.opaque_principal_id
            req_gen = vault.session_generation
            try:
                reply = await _maybe_await(
                    svc.orchestrator.handle_message(
                        thread_id=thread_id,
                        principal_id=req_pid,
                        session_generation=req_gen,
                        text=body.text,
                        attachment_ids=list(body.attachment_ids),
                    )
                )
            except LocalRuntimeUnavailableError as exc:
                raise HTTPException(status_code=503, detail=str(exc)) from exc
            except StaleGenerationError as exc:
                raise HTTPException(status_code=409, detail=str(exc)) from exc
            except (VaultLockedError, StorageClosedError, KeyEvictedError) as exc:
                raise HTTPException(status_code=423, detail="Vault is locked or signed out") from exc

            active_after = _active_vault()
            if (
                active_after is not None
                and active_after.opaque_principal_id == req_pid
                and active_after.session_generation == req_gen
                and thread_id in threads_store
                and threads_store[thread_id].get("principal_id") == req_pid
            ):
                messages_store.setdefault(thread_id, []).append(reply)
            return {"message": reply}

        return {"message": user_msg}

    # ------------------------------------------------------------------
    # HITL Action Approvals & Escalation Consent Decisions
    # ------------------------------------------------------------------

    @app.post(
        "/api/v1/actions/{intent_id}/decide",
        dependencies=[Depends(require_ipc_auth)],
    )
    async def decide_action(intent_id: str, body: _ActionDecisionRequest) -> dict[str, Any]:
        if body.approved:
            _assert_online("action_approval")
        vault = _active_vault()
        if vault is None:
            raise HTTPException(status_code=423, detail="Vault is locked or signed out")
        if svc.action_authorizer is None:
            raise HTTPException(status_code=501, detail="ActionAuthorizer not configured")
        decision = ActionApprovalDecision(
            intent_id=intent_id,
            csprng_nonce=body.csprng_nonce,
            principal_id=vault.opaque_principal_id,
            params_sha256=body.params_sha256,
            approved=body.approved,
            decided_at=datetime.now(UTC),
            comment=body.comment,
        )
        try:
            receipt = await svc.action_authorizer.decide_and_execute(
                decision,
                session_generation=vault.session_generation,
            )
        except (VaultLockedError, StorageClosedError, KeyEvictedError) as exc:
            raise HTTPException(status_code=423, detail="Vault is locked or signed out") from exc
        except (ValueError, PermissionError, StaleGenerationError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return {"ok": True, "receipt": receipt.model_dump(mode="json")}

    @app.post(
        "/api/v1/escalations/{intent_id}/decide",
        dependencies=[Depends(require_ipc_auth)],
    )
    async def decide_escalation(intent_id: str, body: _EscalationDecisionRequest) -> dict[str, Any]:
        if body.approved:
            _assert_online("escalation_approval")
        vault = _active_vault()
        if vault is None:
            raise HTTPException(status_code=423, detail="Vault is locked or signed out")
        if svc.escalation_bridge is None:
            raise HTTPException(status_code=501, detail="Escalation bridge not configured")
        try:
            result = await _maybe_await(
                svc.escalation_bridge.decide_consent(
                    envelope_id=intent_id,
                    csprng_nonce=body.csprng_nonce,
                    payload_sha256=body.payload_sha256,
                    principal_id=vault.opaque_principal_id,
                    session_generation=vault.session_generation,
                    approved=body.approved,
                )
            )
        except (VaultLockedError, StorageClosedError, KeyEvictedError) as exc:
            raise HTTPException(status_code=423, detail="Vault is locked or signed out") from exc
        except (ValueError, PermissionError, StaleGenerationError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return {"ok": True, "result": result}

    @app.post(
        "/api/v1/escalations/{run_id}/cancel",
        dependencies=[Depends(require_ipc_auth)],
    )
    async def cancel_escalation(run_id: str) -> dict[str, Any]:
        vault = _active_vault()
        if vault is None:
            raise HTTPException(status_code=423, detail="Vault is locked or signed out")
        if svc.escalation_bridge is None or not hasattr(svc.escalation_bridge, "cancel_run"):
            raise HTTPException(status_code=501, detail="Escalation bridge not configured")
        await _maybe_await(svc.escalation_bridge.cancel_run(run_id))
        return {"ok": True, "run_id": run_id}

    # ------------------------------------------------------------------
    # Explicit Local Workspace Picker & Per-Turn Attachments
    # ------------------------------------------------------------------

    @app.post("/api/v1/workspace/select", dependencies=[Depends(require_ipc_auth)])
    async def select_workspace(body: _WorkspaceSelectRequest) -> dict[str, Any]:
        vault = _active_vault()
        if vault is None:
            raise HTTPException(status_code=423, detail="Vault is locked or signed out")
        raw_path = body.path or str(Path.home() / "PanoPockets Workspace")
        resolved = Path(raw_path).expanduser().resolve()
        if _is_forbidden_ambient_mount(resolved):
            raise HTTPException(
                status_code=403,
                detail="Ambient home mounts (Documents, Desktop, Downloads, raw home) are forbidden",
            )
        if svc.file_broker is not None and hasattr(svc.file_broker, "select_workspace"):
            try:
                info = await _maybe_await(svc.file_broker.select_workspace(str(resolved)))
            except (PermissionError, ValueError) as exc:
                raise HTTPException(status_code=403, detail=str(exc)) from exc
            workspace_state["active"] = info
            return {"workspace": info}

        if not resolved.is_dir():
            raise HTTPException(status_code=400, detail="Workspace path must be an existing directory")
        info = {
            "path": str(resolved),
            "label": resolved.name,
            "read_only": True,
            "selected_at": datetime.now(UTC).isoformat(),
        }
        workspace_state["active"] = info
        return {"workspace": info}

    @app.post("/api/v1/attachments", dependencies=[Depends(require_ipc_auth)])
    async def upload_attachment(request: Request) -> dict[str, Any]:
        vault = _active_vault()
        if vault is None:
            raise HTTPException(status_code=423, detail="Vault is locked or signed out")
        req_pid = vault.opaque_principal_id
        req_gen = vault.session_generation

        def _assert_same_session() -> ActiveUserVault:
            active = _active_vault()
            if active is None:
                raise HTTPException(status_code=423, detail="Vault is locked or signed out")
            if active.opaque_principal_id != req_pid or active.session_generation != req_gen:
                raise HTTPException(
                    status_code=409,
                    detail="Session changed during attachment upload; stale upload rejected",
                )
            return active

        content_type = request.headers.get("content-type", "")
        is_multipart = "multipart/form-data" in content_type.lower()
        file_buf: bytearray | None = None
        try:
            try:
                if is_multipart:
                    thread_id, filename, mime_type, file_buf = (
                        await _parse_multipart_attachment_in_memory(request)
                    )
                else:
                    thread_id, filename, mime_type, file_buf = (
                        await _parse_json_attachment_in_memory(request)
                    )
            except _AttachmentTooLargeError as exc:
                raise HTTPException(status_code=413, detail=str(exc)) from exc
            except _AttachmentMalformedError as exc:
                raise HTTPException(status_code=400, detail=str(exc)) from exc

            if len(file_buf) > MAX_ATTACHMENT_BYTES:
                raise HTTPException(status_code=413, detail="Attachment exceeds 10 MiB limit")

            # Recheck active session generation AFTER awaiting stream parsing.
            _assert_same_session()
            if (
                thread_id in threads_store
                and threads_store[thread_id].get("principal_id") != req_pid
            ):
                raise HTTPException(status_code=404, detail="Thread not found")

            raw_bytes = bytes(file_buf)

            if svc.file_broker is not None and hasattr(svc.file_broker, "store_attachment"):
                from panopockets.daemon.connectors.file_broker import (
                    FileBrokerError,
                    WorkspaceSecurityError,
                )

                try:
                    ref = await _maybe_await(
                        svc.file_broker.store_attachment(
                            principal_id=req_pid,
                            thread_id=thread_id,
                            filename=filename,
                            content=raw_bytes,
                            mime_type=mime_type,
                        )
                    )
                except WorkspaceSecurityError as exc:
                    raise HTTPException(status_code=403, detail=str(exc)) from exc
                except FileBrokerError as exc:
                    raise HTTPException(status_code=400, detail=str(exc)) from exc

                # Recheck generation under session_lock AFTER awaiting store_attachment so a
                # concurrent account switch/lock/logout cannot leave a stale attachment behind.
                async with session_lock:
                    active = _active_vault()
                    stale = (
                        active is None
                        or active.opaque_principal_id != req_pid
                        or active.session_generation != req_gen
                    )
                    if stale:
                        att_id = (
                            str(ref.get("attachment_id", ""))
                            if isinstance(ref, dict)
                            else str(getattr(ref, "attachment_id", ""))
                        )
                        if att_id and hasattr(svc.file_broker, "remove_attachment"):
                            with contextlib.suppress(Exception):
                                await _maybe_await(svc.file_broker.remove_attachment(att_id))
                        if active is None:
                            raise HTTPException(
                                status_code=423,
                                detail="Vault is locked or signed out",
                            )
                        raise HTTPException(
                            status_code=409,
                            detail="Session changed during attachment upload; stale upload rejected",
                        )
                return {"attachment": ref}

            async with session_lock:
                _assert_same_session()
                attachment_id = f"att-{generate_csprng_hex(16)[:16]}"
                ref = {
                    "attachment_id": attachment_id,
                    "thread_id": thread_id,
                    "principal_id": req_pid,
                    "name": filename,
                    "size_bytes": len(raw_bytes),
                    "mime_type": mime_type,
                    "sha256": sha256_hex(raw_bytes),
                    "source": TaintSource.LOCAL_FILE.value,
                    "trusted": False,
                }
                attachments_store[attachment_id] = ref
            return {"attachment": ref}
        finally:
            _zero_and_clear(file_buf)

    # ------------------------------------------------------------------
    # Authenticated Bounded SSE Stream (header auth only; Last-Event-ID)
    # ------------------------------------------------------------------

    @app.get("/api/v1/events/stream", dependencies=[Depends(require_ipc_auth)])
    async def events_stream(request: Request, max_events: int | None = None) -> StreamingResponse:
        vault = _active_vault()
        pid = vault.opaque_principal_id if vault is not None else None
        gen = vault.session_generation if vault is not None else _current_generation()
        last_event_id = request.headers.get("last-event-id")

        sub = svc.sse_bus.subscribe(
            principal_id=pid,
            session_generation=gen,
            last_event_id=last_event_id,
        )

        async def _generator() -> AsyncIterator[str]:
            try:
                async for frame in sub.iter_frames(max_events=max_events):
                    if await request.is_disconnected():
                        break
                    yield frame
            finally:
                svc.sse_bus.unsubscribe(sub)

        return StreamingResponse(
            _generator(),
            media_type="text/event-stream",
            headers={
                "Cache-Control": "no-cache, no-store",
                "Connection": "keep-alive",
                "X-Accel-Buffering": "no",
            },
        )

    return app


# ---------------------------------------------------------------------------
# Full-Stack Wiring Adapters (Phases 1–6)
# ---------------------------------------------------------------------------


class _VaultDatasetStoreHook:
    """Bridges WorkfrontTieredPoller DatasetStoreHook to EncryptedDatabase + FTS5 + VFS."""

    def __init__(self, vault_manager: UserVaultManager) -> None:
        self._vault_manager = vault_manager

    def _require_vault(self, principal_id: str) -> ActiveUserVault:
        try:
            vault = self._vault_manager.get_active_vault()
        except VaultLockedError as exc:
            raise StaleGenerationError("Vault locked during sync") from exc
        if vault.opaque_principal_id != principal_id:
            raise StaleGenerationError(
                f"Store principal mismatch: {principal_id!r} != {vault.opaque_principal_id!r}"
            )
        return vault

    async def list_local_records(
        self,
        principal_id: str,
        dataset_id: str,
    ) -> dict[str, WorkfrontRecord]:
        vault = self._require_vault(principal_id)
        records = await vault.db.list_records(dataset_id=dataset_id)
        return {rec.record_id: rec for rec in records}

    async def load_cursor_state(
        self,
        principal_id: str,
        dataset_id: str,
    ) -> dict[str, Any] | None:
        vault = self._require_vault(principal_id)
        return await vault.db.get_sync_cursor(dataset_id)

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
        vault = self._require_vault(principal_id)
        vault.assert_generation(session_generation)
        if upserts:
            await vault.db.upsert_records_batch(upserts, session_generation=session_generation)
            for rec in upserts:
                vault.fts.upsert_record(rec)
                vault.vfs.upsert_dataset_record(rec)
        for record_id in tombstones:
            await vault.db.delete_record(
                dataset_id,
                record_id,
                session_generation=session_generation,
            )
            vault.fts.tombstone_purge(dataset_id, record_id)
            vault.vfs.remove_dataset_record(dataset_id, record_id)
        for diff in diffs:
            await vault.db.append_diff(diff, session_generation=session_generation)
        await vault.db.set_sync_cursor(
            dataset_id,
            cursor_state,
            session_generation=session_generation,
        )


class _HeartbeatAdapter:
    """Wraps Stage-1 HeartbeatEvaluator with per-principal alert storage and SSE fan-out."""

    def __init__(self, evaluator: Any, sse_bus: SSEBus) -> None:
        self._evaluator = evaluator
        self._sse_bus = sse_bus
        self._alerts_by_principal: dict[str, list[HeartbeatAlert]] = {}

    def evaluate_and_store(
        self,
        *,
        principal_id: str,
        session_generation: int,
        diffs: Sequence[DatasetDiff],
        current_records: dict[str, WorkfrontRecord],
        previous_records: dict[str, WorkfrontRecord] | None = None,
    ) -> list[HeartbeatAlert]:
        new_alerts: list[HeartbeatAlert] = self._evaluator.evaluate_diffs(
            diffs=diffs,
            current_records=current_records,
            previous_records=previous_records,
        )
        if not new_alerts:
            return []
        bucket = self._alerts_by_principal.setdefault(principal_id, [])
        existing_ids = {a.alert_id for a in bucket}
        for alert in new_alerts:
            if alert.alert_id not in existing_ids:
                bucket.append(alert)
                existing_ids.add(alert.alert_id)
                self._sse_bus.publish(
                    "alert.created",
                    alert.model_dump(mode="json"),
                    principal_id=principal_id,
                    session_generation=session_generation,
                )
        return new_alerts

    def list_alerts(
        self,
        *,
        principal_id: str | None = None,
        unread_only: bool = False,
    ) -> list[HeartbeatAlert]:
        if principal_id is None:
            items = [a for bucket in self._alerts_by_principal.values() for a in bucket]
        else:
            items = list(self._alerts_by_principal.get(principal_id, []))
        return [a for a in items if (not unread_only or not a.acknowledged)]

    def acknowledge_alert(self, alert_id: str, *, principal_id: str | None = None) -> bool:
        targets = (
            [(principal_id, self._alerts_by_principal.get(principal_id, []))]
            if principal_id is not None
            else list(self._alerts_by_principal.items())
        )
        for pid, bucket in targets:
            for idx, alert in enumerate(bucket):
                if alert.alert_id == alert_id:
                    updated = alert.model_copy(update={"acknowledged": True})
                    bucket[idx] = updated
                    self._sse_bus.publish(
                        "alert.acknowledged",
                        {"alert_id": alert_id},
                        principal_id=pid,
                    )
                    return True
        return False

    def clear_principal(self, principal_id: str) -> None:
        self._alerts_by_principal.pop(principal_id, None)


class _SyncPollerAdapter:
    """Bridges WorkfrontTieredPoller to daemon routes, BundleManager skills, and Heartbeat."""

    def __init__(
        self,
        *,
        poller: Any,
        bundle_manager: BundleManager | None,
        automation_auth: AutomationAuthProvider | None,
        vault_manager: UserVaultManager,
        heartbeat_adapter: _HeartbeatAdapter,
        sse_bus: SSEBus,
        workfront_scopes: tuple[str, ...] = (
            "workfront:read:projects",
            "workfront:read:tasks",
            "workfront:read:issues",
            "workfront:read:approvals",
            "workfront:read:notes",
            "workfront:read:metadata",
        ),
    ) -> None:
        self._poller = poller
        self._bundle_manager = bundle_manager
        self._automation_auth = automation_auth
        self._vault_manager = vault_manager
        self._heartbeat = heartbeat_adapter
        self._sse_bus = sse_bus
        self._workfront_scopes = workfront_scopes
        self._active_principal_id: str | None = None

    def set_active_session(self, principal_id: str, session_generation: int) -> None:
        self._active_principal_id = principal_id
        self._poller.set_active_session(principal_id, session_generation)

    def invalidate_session(self) -> int:
        self._active_principal_id = None
        return int(self._poller.invalidate_session())

    async def _execute_sync_pass(
        self,
        *,
        mode: str,
        principal_id: str,
        session_generation: int,
        force_full: bool = False,
        force_t2: bool = False,
    ) -> dict[str, Any]:
        if self._automation_auth is None:
            raise RuntimeError("AutomationAuthProvider not configured for sync")
        if (
            self._bundle_manager is not None
            and self._bundle_manager.check_offline_lease() == OfflineMode.READ_ONLY_OFFLINE
        ):
            return {
                "synced_datasets": 0,
                "diff_count": 0,
                "alert_count": 0,
                "skipped_offline": True,
            }

        vault = self._vault_manager.get_active_vault()
        if vault.opaque_principal_id != principal_id:
            raise StaleGenerationError("Principal mismatch before sync")
        vault.assert_generation(session_generation)

        skills_map = self._bundle_manager.get_skills() if self._bundle_manager else {}
        skill_manifests = [parsed.manifest for parsed in skills_map.values()]
        if not skill_manifests:
            return {"synced_datasets": 0, "diff_count": 0, "alert_count": 0}

        try:
            token = await self._automation_auth.mint_delegated_token(
                vault.principal,
                audience="workfront-api",
                scopes=self._workfront_scopes,
            )
        except PermissionError as exc:
            self._sse_bus.publish(
                "auth.reauth_required",
                {"domain": AuthDomain.AUTOMATION_AUTH.value, "reason": str(exc)},
                principal_id=principal_id,
                session_generation=session_generation,
            )
            if mode == "manual":
                raise
            return {
                "synced_datasets": 0,
                "diff_count": 0,
                "alert_count": 0,
                "reauth_required": True,
                "error": str(exc),
            }

        vault.assert_generation(session_generation)
        previous_by_ds: dict[str, dict[str, WorkfrontRecord]] = {}
        for sm in skill_manifests:
            recs = await vault.db.list_records(dataset_id=sm.dataset_id)
            previous_by_ds[sm.dataset_id] = {r.record_id: r for r in recs}

        if mode == "due":
            results = await self._poller.run_due_ticks(
                skill_manifests,
                token,
                principal_id=principal_id,
                session_generation=session_generation,
            )
        elif mode == "wake":
            results = await self._poller.on_foreground_or_wake(
                skill_manifests,
                token,
                principal_id=principal_id,
                session_generation=session_generation,
            )
        else:
            results = await self._poller.sync_all_siblings(
                skill_manifests,
                token,
                principal_id=principal_id,
                session_generation=session_generation,
                force_full=force_full,
                force_t2=force_t2,
            )

        if any(r.dropped_stale_generation for r in results):
            if mode == "manual":
                raise StaleGenerationError("Session changed during sync; stale results dropped")
            return {
                "synced_datasets": 0,
                "diff_count": 0,
                "alert_count": 0,
                "dropped_stale_generation": True,
            }

        # Re-verify active session generation before reading vault or publishing alerts/SSE.
        vault.assert_generation(session_generation)

        total_diffs = 0
        total_alerts = 0
        for res in results:
            if res.dropped_stale_generation:
                continue
            total_diffs += len(res.diffs)
            if res.diffs:
                vault.assert_generation(session_generation)
                cur_recs = await vault.db.list_records(dataset_id=res.dataset_id)
                cur_map = {r.record_id: r for r in cur_recs}
                alerts = self._heartbeat.evaluate_and_store(
                    principal_id=principal_id,
                    session_generation=session_generation,
                    diffs=res.diffs,
                    current_records=cur_map,
                    previous_records=previous_by_ds.get(res.dataset_id, {}),
                )
                total_alerts += len(alerts)

        vault.assert_generation(session_generation)
        summary = self.get_freshness_summary()
        if results or mode == "manual":
            self._sse_bus.publish(
                "freshness.updated",
                summary,
                principal_id=principal_id,
                session_generation=session_generation,
            )
        return {
            "synced_datasets": len(results),
            "diff_count": total_diffs,
            "alert_count": total_alerts,
            "freshness": summary,
        }

    async def sync_all(
        self,
        *,
        principal_id: str,
        session_generation: int,
        force_full: bool = False,
        force_t2: bool = False,
    ) -> dict[str, Any]:
        return await self._execute_sync_pass(
            mode="manual",
            principal_id=principal_id,
            session_generation=session_generation,
            force_full=force_full,
            force_t2=force_t2,
        )

    async def run_due_sync(
        self,
        *,
        principal_id: str,
        session_generation: int,
    ) -> dict[str, Any]:
        return await self._execute_sync_pass(
            mode="due",
            principal_id=principal_id,
            session_generation=session_generation,
        )

    async def on_wake(
        self,
        *,
        principal_id: str,
        session_generation: int,
    ) -> dict[str, Any]:
        return await self._execute_sync_pass(
            mode="wake",
            principal_id=principal_id,
            session_generation=session_generation,
        )

    def get_freshness_summary(self) -> dict[str, Any]:
        offline_ro = (
            self._bundle_manager is not None
            and self._bundle_manager.check_offline_lease() == OfflineMode.READ_ONLY_OFFLINE
        )
        try:
            active_vault = self._vault_manager.get_active_vault()
        except VaultLockedError:
            active_vault = None
        pid = (
            active_vault.opaque_principal_id
            if active_vault is not None
            else self._active_principal_id
        )
        if active_vault is None or not pid or self._bundle_manager is None:
            return {
                "last_verified_sync_at": None,
                "upstream_freshness": "offline" if offline_ro else "idle",
                "datasets": {},
            }
        statuses: dict[str, dict[str, Any]] = {}
        latest_sync: datetime | None = None
        latest_upstream: datetime | None = None
        for dataset_id in self._bundle_manager.get_skills():
            st: FreshnessStatus = self._poller.get_freshness(pid, dataset_id)
            statuses[dataset_id] = st.model_dump(mode="json")
            if st.last_verified_sync_at and (
                latest_sync is None or st.last_verified_sync_at > latest_sync
            ):
                latest_sync = st.last_verified_sync_at
            if st.upstream_freshness_at and (
                latest_upstream is None or st.upstream_freshness_at > latest_upstream
            ):
                latest_upstream = st.upstream_freshness_at
        return {
            "last_verified_sync_at": latest_sync.isoformat() if latest_sync else None,
            "upstream_freshness": (
                "offline"
                if offline_ro
                else (latest_upstream.isoformat() if latest_upstream else "unknown")
            ),
            "datasets": statuses,
        }


class _FileBrokerAdapter:
    """Bridges LocalFileBroker to daemon workspace/attachment routes."""

    def __init__(self, broker: Any) -> None:
        self._broker = broker
        self._thread_ids: set[str] = set()

    def select_workspace(self, path: str) -> dict[str, Any]:
        selected: Path = self._broker.select_workspace(path)
        return {
            "path": str(selected),
            "label": selected.name,
            "read_only": True,
            "selected_at": datetime.now(UTC).isoformat(),
        }

    async def store_attachment(
        self,
        *,
        principal_id: str,
        thread_id: str,
        filename: str,
        content: bytes,
        mime_type: str,
    ) -> dict[str, Any]:
        rec = await _maybe_await(
            self._broker.store_attachment(
                principal_id=principal_id,
                thread_id=thread_id,
                filename=filename,
                data=content,
            )
        )
        self._thread_ids.add(thread_id)
        return {
            "attachment_id": rec.attachment_id,
            "thread_id": rec.thread_id,
            "name": rec.filename,
            "size_bytes": rec.size_bytes,
            "mime_type": mime_type,
            "sha256": rec.sha256,
            "source": TaintSource.LOCAL_FILE.value,
            "trusted": False,
        }

    def remove_attachment(self, attachment_id: str) -> bool:
        if hasattr(self._broker, "remove_attachment"):
            return bool(self._broker.remove_attachment(attachment_id))
        return False

    def clear_session(self) -> None:
        self._broker.clear_workspace()
        if hasattr(self._broker, "clear_all_attachments"):
            self._broker.clear_all_attachments()
        else:
            for tid in list(self._thread_ids):
                self._broker.clear_thread_attachments(tid)
        self._thread_ids.clear()


class _EscalationBridgeAdapter:
    """Bridges DeepAgentEscalationBridge consent/cancel endpoints to SSEBus."""

    def __init__(
        self,
        *,
        bridge: Any,
        vault_manager: UserVaultManager,
        sse_bus: SSEBus,
    ) -> None:
        self._bridge = bridge
        self._vault_manager = vault_manager
        self._sse_bus = sse_bus

    async def decide_consent(
        self,
        *,
        envelope_id: str,
        csprng_nonce: str,
        payload_sha256: str,
        principal_id: str,
        session_generation: int,
        approved: bool,
    ) -> dict[str, Any]:
        from panopockets.daemon.agent.deepagent_bridge import (
            EscalationConsentDecision,
            EscalationConsentError,
        )

        vault = self._vault_manager.get_active_vault()
        vault.assert_generation(session_generation)
        if vault.opaque_principal_id != principal_id:
            raise PermissionError("Principal mismatch on escalation decision")

        decision = EscalationConsentDecision(
            envelope_id=envelope_id,
            csprng_nonce=csprng_nonce,
            principal_id=principal_id,
            payload_sha256=payload_sha256,
            approved=approved,
            decided_at=datetime.now(UTC),
        )

        envelope = (
            await self._bridge.get_envelope(envelope_id)
            if hasattr(self._bridge, "get_envelope")
            else None
        )
        local_thread_id = envelope.thread_id if envelope is not None else None

        def _on_event(evt: EscalationEvent) -> None:
            evt_name = (
                "escalation.completed"
                if evt.event_type in {"completed", "done", "run_completed", "run_cancelled", "run_failed"}
                else "escalation.progress"
            )
            payload = evt.model_dump(mode="json")
            payload["envelope_id"] = envelope_id
            if local_thread_id is not None:
                payload["local_thread_id"] = local_thread_id
            self._sse_bus.publish(
                evt_name,
                payload,
                principal_id=principal_id,
                session_generation=session_generation,
            )

        try:
            run_handle = await self._bridge.start_approved_escalation(
                principal=vault.principal,
                decision=decision,
                session_generation=session_generation,
                on_event=_on_event,
            )
        except EscalationConsentError as exc:
            if not approved and "denied" in str(exc).lower():
                return {"envelope_id": envelope_id, "approved": False, "status": "denied"}
            raise

        return {
            "envelope_id": run_handle.envelope_id,
            "thread_id": run_handle.thread_id,
            "local_thread_id": local_thread_id,
            "run_id": run_handle.run_id,
            "status": run_handle.status.value,
            "approved": True,
        }

    async def cancel_run(self, run_id: str) -> None:
        await self._bridge.cancel_run(run_id)


class _UnavailableLocalRuntime:
    """Fail-closed LocalAgentRuntime used before policy activation or on invalid/unavailable provider."""

    def __init__(self, reason: str, *, provider_name: str = "unavailable") -> None:
        self._reason = reason
        self._provider_name = provider_name

    @property
    def provider_name(self) -> str:
        return self._provider_name

    @property
    def reason(self) -> str:
        return self._reason

    async def health_check(self) -> bool:
        return False

    async def run_turn(self, request: Any) -> AsyncIterator[Any]:
        del request
        raise LocalRuntimeUnavailableError(self._reason)
        if False:  # pragma: no cover
            yield None

    async def submit_tool_results(
        self,
        thread_id: str,
        results: list[Any],
    ) -> AsyncIterator[Any]:
        del thread_id, results
        raise LocalRuntimeUnavailableError(self._reason)
        if False:  # pragma: no cover
            yield None

    async def cancel_turn(self, thread_id: str) -> None:
        del thread_id

    async def reset_session(self, thread_id: str) -> None:
        del thread_id

    async def shutdown(self) -> None:
        return None


@dataclass
class _RuntimeSlot:
    runtime: Any
    fingerprint: str | None
    in_flight: int = 0
    retired: bool = False
    shutdown_started: bool = False
    shutdown_done: bool = False


class _RuntimeManager:
    """Manages signed-policy LocalAgentRuntime selection and safe in-flight lifetime.

    - Preserves explicitly injected runtimes (never overwritten by policy refreshes).
    - Fails closed via _UnavailableLocalRuntime before first policy activation or whenever
      signed policy selects an unknown/unavailable provider.
    - Tracks in-flight turn refcounts per runtime slot so hot-swapping policy never tears
      down an active runtime mid-turn, while guaranteeing retired runtimes shut down cleanly
      once their last in-flight turn exits (or on daemon shutdown).
    """

    def __init__(
        self,
        *,
        injected_runtime: Any | None,
        selector: Callable[[dict[str, Any]], Any],
        fingerprint_fn: Callable[[dict[str, Any]], str],
    ) -> None:
        self._selector = selector
        self._fingerprint_fn = fingerprint_fn
        self._is_injected = injected_runtime is not None
        if injected_runtime is not None:
            self._current = _RuntimeSlot(runtime=injected_runtime, fingerprint=None)
        else:
            self._current = _RuntimeSlot(
                runtime=_UnavailableLocalRuntime(
                    "Local agent runtime unavailable: no verified control-plane policy activated"
                ),
                fingerprint=None,
            )
        self._retired: list[_RuntimeSlot] = []
        self._shutdown_tasks: set[asyncio.Task[Any]] = set()

    @property
    def is_injected(self) -> bool:
        return self._is_injected

    @property
    def current_runtime(self) -> Any:
        return self._current.runtime

    @property
    def is_available(self) -> bool:
        return not isinstance(self._current.runtime, _UnavailableLocalRuntime)

    def get_status(self) -> dict[str, Any]:
        rt = self._current.runtime
        unavailable = isinstance(rt, _UnavailableLocalRuntime)
        return {
            "provider": getattr(rt, "provider_name", "unknown"),
            "available": not unavailable,
            "error": rt.reason if unavailable else None,
            "injected": self._is_injected,
        }

    def assert_available(self) -> None:
        rt = self._current.runtime
        if isinstance(rt, _UnavailableLocalRuntime):
            raise LocalRuntimeUnavailableError(rt.reason)

    def apply_policy(self, policy_cfg: dict[str, Any]) -> bool:
        if self._is_injected:
            return False
        fp = self._fingerprint_fn(policy_cfg)
        if (
            not isinstance(self._current.runtime, _UnavailableLocalRuntime)
            and self._current.fingerprint == fp
        ):
            return False
        try:
            new_rt = self._selector(policy_cfg)
            new_fp: str | None = fp
        except Exception as exc:
            logger.warning("Signed local_runtime policy failed closed: %s", exc)
            new_rt = _UnavailableLocalRuntime(
                f"Local agent runtime unavailable (fail-closed): {exc}"
            )
            new_fp = None
        old_slot = self._current
        self._current = _RuntimeSlot(runtime=new_rt, fingerprint=new_fp)
        self._retire_slot(old_slot)
        return True

    def _start_slot_shutdown_task(
        self,
        loop: asyncio.AbstractEventLoop,
        slot: _RuntimeSlot,
    ) -> asyncio.Task[None]:
        slot.shutdown_started = True
        task = loop.create_task(
            self._shutdown_slot(slot),
            name="panopockets-retire-runtime",
        )
        self._shutdown_tasks.add(task)
        task.add_done_callback(self._shutdown_tasks.discard)
        return task

    def _retire_slot(self, slot: _RuntimeSlot) -> None:
        slot.retired = True
        if slot.shutdown_done or slot.shutdown_started:
            return
        if slot.in_flight > 0:
            if slot not in self._retired:
                self._retired.append(slot)
            return
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            if slot not in self._retired:
                self._retired.append(slot)
            return
        self._start_slot_shutdown_task(loop, slot)

    async def _shutdown_slot(self, slot: _RuntimeSlot) -> None:
        slot.shutdown_started = True
        try:
            if hasattr(slot.runtime, "shutdown"):
                await _maybe_await(slot.runtime.shutdown())
        except Exception as exc:
            logger.warning("Retired local runtime shutdown failed: %s", exc)
        finally:
            slot.shutdown_done = True
            with contextlib.suppress(ValueError):
                self._retired.remove(slot)

    @asynccontextmanager
    async def lease(self) -> AsyncIterator[Any]:
        slot = self._current
        if isinstance(slot.runtime, _UnavailableLocalRuntime):
            raise LocalRuntimeUnavailableError(slot.runtime.reason)
        slot.in_flight += 1
        try:
            yield slot.runtime
        finally:
            slot.in_flight -= 1
            if slot.retired and slot.in_flight == 0 and not slot.shutdown_started:
                task = self._start_slot_shutdown_task(asyncio.get_running_loop(), slot)
                await asyncio.shield(task)

    async def drain_retired(self) -> None:
        for slot in list(self._retired):
            if slot.in_flight == 0 and not slot.shutdown_started and not slot.shutdown_done:
                await self._shutdown_slot(slot)

    async def shutdown_all(self) -> None:
        if self._shutdown_tasks:
            await asyncio.gather(*list(self._shutdown_tasks), return_exceptions=True)
        for slot in list(self._retired):
            if not slot.shutdown_done and not slot.shutdown_started:
                await self._shutdown_slot(slot)
        cur = self._current
        if not cur.shutdown_done and not cur.shutdown_started:
            await self._shutdown_slot(cur)


class _OrchestratorAdapter:
    """Bridges GraphOrchestrator turns to daemon thread routes and SSE events.

    Dynamically rebinds to the active unlocked ActiveUserVault's real :memory: FTS5,
    RAM VFS, and EncryptedSqliteSaver checkpointer on login/switch, and unbinds/clears
    them immediately on lock/logout/switch.
    """

    def __init__(
        self,
        *,
        orchestrator_factory: Callable[[ActiveUserVault], Any],
        runtime_manager: _RuntimeManager,
        broker: Any,
        bundle_manager: BundleManager | None,
        vault_manager: UserVaultManager,
        automation_auth: AutomationAuthProvider | None,
        workiq_provider_getter: Callable[[], Any | None],
        sse_bus: SSEBus,
        on_unbind: Callable[[], None] | None = None,
    ) -> None:
        self._orchestrator_factory = orchestrator_factory
        self._runtime_manager = runtime_manager
        self._broker = broker
        self._bundle_manager = bundle_manager
        self._vault_manager = vault_manager
        self._automation_auth = automation_auth
        self._workiq_provider_getter = workiq_provider_getter
        self._sse_bus = sse_bus
        self._on_unbind = on_unbind
        self._bound_key: tuple[str, int] | None = None
        self._orchestrator: Any | None = None

    @property
    def active_orchestrator(self) -> Any | None:
        return self._orchestrator

    @property
    def active_runtime(self) -> Any:
        return self._runtime_manager.current_runtime

    @property
    def has_workiq(self) -> bool:
        return self._workiq_provider_getter() is not None

    def get_runtime_status(self) -> dict[str, Any]:
        return self._runtime_manager.get_status()

    def assert_runtime_available(self) -> None:
        self._runtime_manager.assert_available()

    def bind_vault(self, vault: ActiveUserVault) -> None:
        if self._orchestrator is not None:
            self.unbind_vault()
        self._bound_key = (vault.opaque_principal_id, vault.session_generation)
        self._orchestrator = self._orchestrator_factory(vault)

    def refresh_binding(self) -> None:
        """Hot-update bound orchestrator in-place when policy/runtime/Work IQ changes."""
        if self._bound_key is None or self._orchestrator is None:
            return
        try:
            vault = self._vault_manager.get_active_vault()
        except VaultLockedError:
            self.unbind_vault()
            return
        if (vault.opaque_principal_id, vault.session_generation) != self._bound_key:
            self.unbind_vault()
            return
        if hasattr(self._orchestrator, "update_configuration"):
            soul_text = (
                self._bundle_manager.get_text("SOUL.md")
                if self._bundle_manager is not None
                else None
            )
            instructions = (
                soul_text.strip()
                if soul_text and soul_text.strip()
                else "You are PanoPockets, an enterprise-governed assistant."
            )
            origins = (
                tuple(self._bundle_manager.get_allowed_link_origins())
                if self._bundle_manager is not None
                else ("http://127.0.0.1",)
            )
            self._orchestrator.update_configuration(
                runtime=self._runtime_manager.current_runtime,
                workiq_provider=self._workiq_provider_getter(),
                update_workiq=True,
                system_instructions=instructions,
                allowed_link_origins=origins,
            )
        else:
            self._orchestrator = self._orchestrator_factory(vault)

    def unbind_vault(self) -> None:
        self._bound_key = None
        self._orchestrator = None
        if self._on_unbind is not None:
            self._on_unbind()

    def _ensure_bound(self, vault: ActiveUserVault) -> Any:
        key = (vault.opaque_principal_id, vault.session_generation)
        if self._orchestrator is None or self._bound_key != key:
            self.bind_vault(vault)
        return self._orchestrator

    async def handle_message(
        self,
        *,
        thread_id: str,
        principal_id: str,
        session_generation: int,
        text: str,
        attachment_ids: list[str],
    ) -> dict[str, Any]:
        vault = self._vault_manager.get_active_vault()
        vault.assert_generation(session_generation)
        if vault.opaque_principal_id != principal_id:
            raise StaleGenerationError("Principal mismatch during chat turn")

        async with self._runtime_manager.lease() as leased_runtime:
            orchestrator = self._ensure_bound(vault)

            if self._bundle_manager is not None:
                self._broker.set_offline_mode(self._bundle_manager.check_offline_lease())

            workiq_token = None
            if self.has_workiq and self._automation_auth is not None:
                try:
                    workiq_token = await self._automation_auth.mint_delegated_token(
                        vault.principal,
                        audience="m365-workiq",
                        scopes=(
                            "workiq:read:mail",
                            "workiq:read:calendar",
                            "workiq:read:teams",
                            "workiq:read:files",
                        ),
                    )
                except Exception as exc:
                    logger.debug("Skipping Work IQ token mint for turn: %s", exc)

            result = await orchestrator.run_turn(
                thread_id=thread_id,
                principal=vault.principal,
                session_generation=session_generation,
                user_message=text,
                attachment_ids=attachment_ids,
                workiq_token=workiq_token,
                runtime_override=leased_runtime,
            )
        msg_payload: dict[str, Any] = {
            "message_id": f"msg-{generate_csprng_hex(16)[:16]}",
            "thread_id": result.thread_id,
            "role": "assistant",
            "text": result.narrative,
            "created_at": datetime.now(UTC).isoformat(),
            "tainted": result.taint_state.has_tainted_input,
            "taint_state": result.taint_state.model_dump(mode="json"),
            "a2ui_surfaces": list(result.a2ui_surfaces),
            "a2uiSurface": result.a2ui_surfaces[0] if result.a2ui_surfaces else None,
            "pending_action_intent": (
                result.pending_action_intent.model_dump(mode="json")
                if result.pending_action_intent is not None
                else None
            ),
            "pending_escalation_envelope": (
                result.pending_escalation_envelope.model_dump(mode="json")
                if result.pending_escalation_envelope is not None
                else None
            ),
            "fast_path_ms": result.fast_path_ms,
            "offline_degraded": result.offline_degraded,
            "tool_calls_used": result.tool_calls_used,
            "session_generation": result.session_generation,
        }
        self._sse_bus.publish(
            "message.created",
            {"thread_id": result.thread_id, "message": msg_payload},
            principal_id=principal_id,
            session_generation=session_generation,
        )
        if result.a2ui_surfaces:
            self._sse_bus.publish(
                "surface.updated",
                {"thread_id": result.thread_id, "surfaces": list(result.a2ui_surfaces)},
                principal_id=principal_id,
                session_generation=session_generation,
            )
        return msg_payload


def select_local_runtime(
    policy_cfg: dict[str, Any],
    *,
    environment: Environment = Environment.SANDBOX,
    copilot_cli_path: str | Path | None = None,
    gateway_endpoint_url: str | None = None,
    gateway_api_key: str | None = None,
    gateway_allowed_hosts: tuple[str, ...] = (),
    gateway_transport: httpx.AsyncBaseTransport | None = None,
    fallback_runtime: Any | None = None,
) -> Any:
    """Select LocalAgentRuntime from signed policy.yaml, failing closed on unknown/unavailable."""
    from panopockets.daemon.agent.runtime_copilot import (
        CopilotEmptyRuntime,
        resolve_pinned_copilot_cli,
    )
    from panopockets.daemon.agent.runtime_gateway import CorporateGatewayRuntime
    from panopockets.daemon.agent.runtime_sandbox import SandboxFakeRuntime

    rt_cfg = policy_cfg.get("local_runtime") if isinstance(policy_cfg, dict) else None
    if not isinstance(rt_cfg, dict):
        raise ValueError("Signed policy missing local_runtime configuration")

    raw_provider = rt_cfg.get("provider")
    if not isinstance(raw_provider, str) or not raw_provider.strip():
        raise ValueError("Signed policy missing local_runtime.provider")
    provider = raw_provider.strip().lower()

    if provider == "corporate_gateway":
        endpoint = (
            gateway_endpoint_url
            or str(
                rt_cfg.get("gateway_url")
                or rt_cfg.get("endpoint_url")
                or os.environ.get("PANOPOCKETS_GATEWAY_URL", "")
            )
        ).strip()
        if not endpoint:
            raise ValueError(
                "corporate_gateway provider unavailable: gateway_url / gateway_endpoint_url not configured"
            )
        raw_hosts = rt_cfg.get("allowed_hosts")
        policy_hosts = (
            tuple(str(h).strip() for h in raw_hosts if isinstance(h, str) and h.strip())
            if isinstance(raw_hosts, list)
            else ()
        )
        resolved_allowed_hosts = gateway_allowed_hosts or policy_hosts
        timeout_s = float(rt_cfg.get("turn_timeout_seconds", 60.0))
        if timeout_s <= 0:
            raise ValueError(f"Invalid local_runtime.turn_timeout_seconds: {timeout_s}")
        return CorporateGatewayRuntime(
            endpoint_url=endpoint,
            model=str(rt_cfg.get("model", "corp-default")),
            api_key=gateway_api_key or os.environ.get("PANOPOCKETS_GATEWAY_API_KEY"),
            allowed_hosts=resolved_allowed_hosts,
            transport=gateway_transport,
            timeout_seconds=timeout_s,
        )

    if provider == "sandbox_fake":
        if environment != Environment.SANDBOX:
            raise ValueError("sandbox_fake runtime is strictly forbidden outside sandbox environment")
        return fallback_runtime or SandboxFakeRuntime()

    if provider == "copilot_empty":
        explicit_cli = (
            copilot_cli_path if copilot_cli_path is not None else os.environ.get("COPILOT_CLI_PATH")
        )
        explicit_cli_str = str(explicit_cli).strip() if explicit_cli is not None else ""
        resolved_cli = resolve_pinned_copilot_cli(explicit_cli_str) if explicit_cli_str else None
        if explicit_cli_str and resolved_cli is None:
            raise ValueError(
                f"copilot_empty provider unavailable: pinned CLI binary not found at {explicit_cli_str!r}"
            )
        resolved_fallback = fallback_runtime
        allow_sandbox_fallback = rt_cfg.get("allow_sandbox_fallback", True) is not False
        if resolved_cli is None and resolved_fallback is None:
            if environment == Environment.SANDBOX and allow_sandbox_fallback:
                resolved_fallback = SandboxFakeRuntime()
            else:
                raise ValueError(
                    "copilot_empty provider unavailable: pinned COPILOT_CLI_PATH is not configured"
                )
        return CopilotEmptyRuntime(
            cli_path=resolved_cli,
            fallback_runtime=resolved_fallback,
        )

    raise ValueError(f"Unknown local_runtime.provider in signed policy: {provider!r}")


def _is_workiq_enabled_in_connectors(connectors_cfg: dict[str, Any]) -> bool:
    if not isinstance(connectors_cfg, dict):
        return False
    wiq_cfg = connectors_cfg.get("workiq_mcp")
    if not isinstance(wiq_cfg, dict):
        return False
    return wiq_cfg.get("enabled") is True


def _build_workiq_policy_from_connectors(connectors_cfg: dict[str, Any]) -> Any:
    """Build WorkIQPolicyConfig from signed connectors.yaml (fail-closed enabled flag)."""
    from panopockets.daemon.connectors.workiq_proxy import WorkIQPolicyConfig

    wiq_cfg = (
        connectors_cfg.get("workiq_mcp")
        if isinstance(connectors_cfg.get("workiq_mcp"), dict)
        else {}
    )
    proxy_cfg = (
        wiq_cfg.get("proxy_policy") if isinstance(wiq_cfg.get("proxy_policy"), dict) else {}
    )
    defaults = WorkIQPolicyConfig()
    allowed_tools = tuple(proxy_cfg.get("allowed_tools") or defaults.allowed_tools)
    blocked_tools = tuple(proxy_cfg.get("blocked_tools") or defaults.blocked_tools)
    allowed_odata = tuple(
        proxy_cfg.get("allowed_odata_collections") or defaults.allowed_odata_collections
    )
    return WorkIQPolicyConfig(
        enabled=_is_workiq_enabled_in_connectors(connectors_cfg),
        allowed_tools=allowed_tools,
        blocked_tools=blocked_tools,
        allowed_odata_collections=allowed_odata,
        max_top=int(proxy_cfg.get("max_top", defaults.max_top)),
        max_select_fields=int(proxy_cfg.get("max_select_fields", defaults.max_select_fields)),
        max_response_bytes=int(proxy_cfg.get("max_response_bytes", defaults.max_response_bytes)),
    )


def build_full_daemon_app(
    *,
    bundle_manager: BundleManager,
    vault_manager: UserVaultManager,
    identity_provider: IdentityProvider,
    automation_auth: AutomationAuthProvider,
    sync_provider: Any,
    deepagent_provider: Any,
    workiq_provider: Any | None = None,
    file_broker: Any | None = None,
    local_runtime: Any | None = None,
    action_handlers: dict[str, Any] | None = None,
    lifecycle: DaemonLifecycle | None = None,
    sse_bus: SSEBus | None = None,
    ipc_token: str | None = None,
    allowed_origins: frozenset[str] | None = None,
    environment: Environment = Environment.SANDBOX,
    sync_http_client: httpx.AsyncClient | None = None,
    auto_poll_enabled: bool = True,
    poll_tick_interval_seconds: float = 5.0,
    control_plane_refresh_interval_seconds: float = 60.0,
    copilot_cli_path: str | Path | None = None,
    gateway_endpoint_url: str | None = None,
    gateway_api_key: str | None = None,
    gateway_allowed_hosts: tuple[str, ...] = (),
    gateway_transport: httpx.AsyncBaseTransport | None = None,
) -> FastAPI:
    """Wire all real Phase 1–6 components into a single locked PanoPockets FastAPI daemon."""
    from panopockets.daemon.agent.action_authorizer import DaemonActionAuthorizer
    from panopockets.daemon.agent.capability_broker import (
        DEFAULT_ALLOWLISTED_TOOLS,
        CapabilityBroker,
    )
    from panopockets.daemon.agent.deepagent_bridge import DeepAgentEscalationBridge
    from panopockets.daemon.agent.graph_orchestrator import GraphOrchestrator
    from panopockets.daemon.connectors.file_broker import LocalFileBroker
    from panopockets.daemon.sync.heartbeat import (
        HeartbeatEvaluator,
        default_heartbeat_config,
        parse_heartbeat_markdown,
    )
    from panopockets.daemon.sync.tiered_poller import WorkfrontTieredPoller
    from panopockets.daemon.sync.workfront_models import WorkfrontMetadataAdapter

    bus = sse_bus or SSEBus()
    policy = bundle_manager.get_policy()
    hitl_cfg = policy.get("hitl") if isinstance(policy.get("hitl"), dict) else {}
    live_mutations = bool(hitl_cfg.get("v1_live_mutations_enabled", False))
    allowed_actions = tuple(hitl_cfg.get("allowed_mock_action_types") or ()) or None

    offline_fn = bundle_manager.check_offline_lease

    metadata_adapter = WorkfrontMetadataAdapter()
    store_hook = _VaultDatasetStoreHook(vault_manager)

    def _resolve_heartbeat_config() -> Any:
        hb_text = bundle_manager.get_text("HEARTBEAT.md")
        if hb_text:
            return parse_heartbeat_markdown(hb_text)
        return default_heartbeat_config()

    heartbeat_eval = HeartbeatEvaluator(
        config=_resolve_heartbeat_config(),
        metadata=metadata_adapter,
    )
    heartbeat_adapter = _HeartbeatAdapter(heartbeat_eval, bus)

    def _generation_provider() -> tuple[str, int]:
        try:
            active = vault_manager.get_active_vault()
            return active.opaque_principal_id, active.session_generation
        except VaultLockedError:
            return "", vault_manager.current_generation

    poller = WorkfrontTieredPoller(
        provider=sync_provider,
        store=store_hook,
        metadata=metadata_adapter,
        generation_provider=_generation_provider,
    )
    sync_adapter = _SyncPollerAdapter(
        poller=poller,
        bundle_manager=bundle_manager,
        automation_auth=automation_auth,
        vault_manager=vault_manager,
        heartbeat_adapter=heartbeat_adapter,
        sse_bus=bus,
    )

    broker_files = file_broker or LocalFileBroker()
    file_adapter = _FileBrokerAdapter(broker_files)

    workiq_tools = frozenset({"workiq_fetch", "workiq_ask"})
    workiq_enabled_ref: dict[str, bool] = {"enabled": False}
    workiq_stop_tasks: set[asyncio.Task[Any]] = set()

    capability_broker = CapabilityBroker(
        allowlisted_tools=DEFAULT_ALLOWLISTED_TOOLS - workiq_tools,
        offline_mode=offline_fn(),
    )
    authorizer = DaemonActionAuthorizer(
        allowed_action_types=allowed_actions,
        live_mutations_enabled=live_mutations,
        handlers=action_handlers,
        offline_mode_provider=offline_fn,
    )
    esc_bridge = DeepAgentEscalationBridge(
        provider=deepagent_provider,
        offline_mode_provider=offline_fn,
    )
    esc_adapter = _EscalationBridgeAdapter(
        bridge=esc_bridge,
        vault_manager=vault_manager,
        sse_bus=bus,
    )

    def _select_runtime_from_policy(cur_policy: dict[str, Any]) -> Any:
        return select_local_runtime(
            cur_policy,
            environment=environment,
            copilot_cli_path=copilot_cli_path,
            gateway_endpoint_url=gateway_endpoint_url,
            gateway_api_key=gateway_api_key,
            gateway_allowed_hosts=gateway_allowed_hosts,
            gateway_transport=gateway_transport,
        )

    def _runtime_fingerprint(cur_policy: dict[str, Any]) -> str:
        rt_cfg = (
            cur_policy.get("local_runtime")
            if isinstance(cur_policy.get("local_runtime"), dict)
            else None
        )
        api_key_val = gateway_api_key or os.environ.get("PANOPOCKETS_GATEWAY_API_KEY", "")
        fp_obj = {
            "environment": environment.value,
            "local_runtime": rt_cfg,
            "copilot_cli_path": (
                str(copilot_cli_path)
                if copilot_cli_path is not None
                else os.environ.get("COPILOT_CLI_PATH", "")
            ),
            "gateway_endpoint_url": (
                gateway_endpoint_url
                if gateway_endpoint_url is not None
                else os.environ.get("PANOPOCKETS_GATEWAY_URL", "")
            ),
            "gateway_api_key_hash": sha256_hex(api_key_val.encode("utf-8")),
            "gateway_allowed_hosts": list(gateway_allowed_hosts),
        }
        return json.dumps(fp_obj, sort_keys=True, default=str)

    runtime_manager = _RuntimeManager(
        injected_runtime=local_runtime,
        selector=_select_runtime_from_policy,
        fingerprint_fn=_runtime_fingerprint,
    )

    def _active_workiq_provider() -> Any | None:
        return workiq_provider if workiq_enabled_ref["enabled"] else None

    def _schedule_workiq_stop() -> None:
        if workiq_provider is None or not hasattr(workiq_provider, "stop"):
            return
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            return

        async def _stop_if_still_disabled() -> None:
            if not workiq_enabled_ref["enabled"]:
                await _maybe_await(workiq_provider.stop())

        task = loop.create_task(
            _stop_if_still_disabled(),
            name="panopockets-workiq-disable-stop",
        )
        workiq_stop_tasks.add(task)
        task.add_done_callback(workiq_stop_tasks.discard)

    def _freshness_lookup() -> FreshnessStatus | None:
        try:
            active = vault_manager.get_active_vault()
        except VaultLockedError:
            return None
        pid = active.opaque_principal_id
        for ds in bundle_manager.get_skills():
            return poller.get_freshness(pid, ds)
        return None

    def _orchestrator_factory(vault: ActiveUserVault) -> GraphOrchestrator:
        def _vault_records_provider(bound_vault: ActiveUserVault = vault) -> list[WorkfrontRecord]:
            try:
                active = vault_manager.get_active_vault()
            except VaultLockedError:
                return []
            if (
                active is not bound_vault
                or active.opaque_principal_id != bound_vault.opaque_principal_id
                or active.session_generation != bound_vault.session_generation
            ):
                return []
            return bound_vault.vfs.list_dataset_records()

        soul_text = bundle_manager.get_text("SOUL.md")
        return GraphOrchestrator(
            runtime=runtime_manager.current_runtime,
            broker=capability_broker,
            action_authorizer=authorizer,
            escalation_bridge=esc_bridge,
            workiq_provider=_active_workiq_provider(),
            file_broker=broker_files,
            fts=vault.fts,
            vfs=vault.vfs,
            checkpointer=vault.checkpointer,
            records_provider=_vault_records_provider,
            freshness_provider=_freshness_lookup,
            generation_checker=vault_manager.assert_generation,
            system_instructions=(
                soul_text.strip()
                if soul_text and soul_text.strip()
                else "You are PanoPockets, an enterprise-governed assistant."
            ),
            allowed_link_origins=tuple(bundle_manager.get_allowed_link_origins()),
        )

    orch_adapter = _OrchestratorAdapter(
        orchestrator_factory=_orchestrator_factory,
        runtime_manager=runtime_manager,
        broker=capability_broker,
        bundle_manager=bundle_manager,
        vault_manager=vault_manager,
        automation_auth=automation_auth,
        workiq_provider_getter=_active_workiq_provider,
        sse_bus=bus,
    )

    def _apply_bundle_policy(_verified: Any = None) -> None:
        cur_policy = bundle_manager.get_policy()
        cur_hitl = cur_policy.get("hitl") if isinstance(cur_policy.get("hitl"), dict) else {}
        authorizer.update_policy(
            allowed_action_types=tuple(cur_hitl.get("allowed_mock_action_types") or ()) or None,
            live_mutations_enabled=bool(cur_hitl.get("v1_live_mutations_enabled", False)),
        )
        heartbeat_eval.update_config(_resolve_heartbeat_config())

        connectors_cfg = bundle_manager.get_config("connectors.yaml")
        effective_workiq_enabled = (
            workiq_provider is not None and _is_workiq_enabled_in_connectors(connectors_cfg)
        )
        workiq_enabled_ref["enabled"] = effective_workiq_enabled

        rt_cfg = (
            cur_policy.get("local_runtime")
            if isinstance(cur_policy.get("local_runtime"), dict)
            else {}
        )
        raw_max_calls = rt_cfg.get("max_tool_calls_per_turn")
        max_calls: int | None = None
        if isinstance(raw_max_calls, int) and raw_max_calls >= 1:
            max_calls = raw_max_calls
        allowlist = (
            DEFAULT_ALLOWLISTED_TOOLS
            if effective_workiq_enabled
            else (DEFAULT_ALLOWLISTED_TOOLS - workiq_tools)
        )
        capability_broker.update_policy(
            allowlisted_tools=allowlist,
            max_tool_calls_per_turn=max_calls,
        )
        capability_broker.set_offline_mode(bundle_manager.check_offline_lease())

        if workiq_provider is not None:
            if hasattr(workiq_provider, "update_policy"):
                workiq_provider.update_policy(_build_workiq_policy_from_connectors(connectors_cfg))
            if not effective_workiq_enabled:
                _schedule_workiq_stop()

        runtime_manager.apply_policy(cur_policy)
        orch_adapter.refresh_binding()

    def _on_bundle_mode_change(mode: OfflineMode, reason: str | None) -> None:
        capability_broker.set_offline_mode(mode)
        if mode == OfflineMode.READ_ONLY_OFFLINE:
            bus.publish(
                "bundle.degraded",
                {
                    "offline_mode": mode.value,
                    "read_only_offline": True,
                    "reason": reason or "control-plane lease expired",
                },
                session_generation=0,
            )

    bundle_manager.register_on_activate(_apply_bundle_policy)
    bundle_manager.register_on_mode_change(_on_bundle_mode_change)
    if bundle_manager.active_bundle is not None:
        _apply_bundle_policy()
    elif workiq_provider is not None and hasattr(workiq_provider, "update_policy"):
        workiq_provider.update_policy(_build_workiq_policy_from_connectors({}))

    async def _maybe_start_workiq() -> None:
        if workiq_provider is not None and workiq_enabled_ref["enabled"]:
            await _maybe_await(workiq_provider.start())

    async def _stop_workiq_and_pending() -> None:
        if workiq_stop_tasks:
            await asyncio.gather(*list(workiq_stop_tasks), return_exceptions=True)
        if workiq_provider is not None and hasattr(workiq_provider, "stop"):
            await _maybe_await(workiq_provider.stop())

    startup_hooks: list[Callable[[], Any]] = [runtime_manager.drain_retired]
    shutdown_hooks: list[Callable[[], Any]] = []
    if workiq_provider is not None:
        startup_hooks.append(_maybe_start_workiq)
        shutdown_hooks.append(_stop_workiq_and_pending)
    shutdown_hooks.append(runtime_manager.shutdown_all)
    shutdown_hooks.append(broker_files.wipe_and_close)
    if hasattr(deepagent_provider, "close"):
        shutdown_hooks.append(deepagent_provider.close)
    if hasattr(automation_auth, "close"):
        shutdown_hooks.append(automation_auth.close)
    if sync_http_client is not None:
        shutdown_hooks.append(sync_http_client.aclose)

    services = DaemonServices(
        bundle_manager=bundle_manager,
        vault_manager=vault_manager,
        sse_bus=bus,
        lifecycle=lifecycle,
        identity_provider=identity_provider,
        automation_auth=automation_auth,
        action_authorizer=authorizer,
        sync_poller=sync_adapter,
        heartbeat=heartbeat_adapter,
        orchestrator=orch_adapter,
        escalation_bridge=esc_adapter,
        file_broker=file_adapter,
        workiq_provider=workiq_provider,
        environment=environment,
        auto_poll_enabled=auto_poll_enabled,
        poll_tick_interval_seconds=poll_tick_interval_seconds,
        control_plane_refresh_interval_seconds=control_plane_refresh_interval_seconds,
        ipc_token=ipc_token,
        allowed_origins=allowed_origins,
        startup_hooks=startup_hooks,
        shutdown_hooks=shutdown_hooks,
    )
    return create_daemon_app(services)


def build_sandbox_app_from_env(
    *,
    ipc_token: str | None = None,
    lifecycle: DaemonLifecycle | None = None,
) -> FastAPI:
    """Build a full loopback sandbox daemon wired to trusted Control Plane + sandbox services."""
    from panopockets.control_plane.tuf_signer import (
        TUFKeyStore,
        TUFLitePublisher,
        load_release_from_dir,
    )
    from panopockets.daemon.agent.deepagent_bridge import HttpMainDeepAgentProvider
    from panopockets.daemon.bundle_manager import (
        HttpControlPlaneProvider,
        StaticControlPlaneProvider,
    )
    from panopockets.daemon.connectors.automation_auth import HttpAutomationAuthProvider
    from panopockets.daemon.connectors.workiq_proxy import WorkIQMCPPolicyProxy
    from panopockets.daemon.storage.keystore import InMemoryKeyStore, OSKeyringKeyStore
    from panopockets.daemon.sync.tiered_poller import HttpWorkfrontSyncProvider
    from panopockets.sandbox.mock_automation_auth import SandboxIdentityProvider

    env_raw = os.environ.get("PANOPOCKETS_ENV", "sandbox").strip().lower() or "sandbox"
    environment = Environment(env_raw)
    vault_dir = Path(os.environ.get("PANOPOCKETS_VAULT_DIR", Path.home() / ".panopockets"))
    bundle_dir = Path(os.environ.get("PANOPOCKETS_BUNDLE_DIR", "control_plane_bundle"))
    cp_url = os.environ.get("PANOPOCKETS_CONTROL_PLANE_URL", "").strip()
    pinned_root_env = os.environ.get("PANOPOCKETS_PINNED_ROOT", "").strip()
    release_dir_env = os.environ.get("PANOPOCKETS_RELEASE_DIR", "").strip()
    state_path_env = os.environ.get("PANOPOCKETS_BUNDLE_STATE_PATH", "").strip()
    auth_url = os.environ.get("PANOPOCKETS_AUTH_URL", "http://127.0.0.1:8791").rstrip("/")
    wf_url = os.environ.get("PANOPOCKETS_WORKFRONT_URL", "http://127.0.0.1:8792").rstrip("/")
    da_url = os.environ.get("PANOPOCKETS_DEEPAGENT_URL", "http://127.0.0.1:8793").rstrip("/")
    use_mem_ks = os.environ.get("PANOPOCKETS_KEYSTORE", "os").lower() == "memory"
    disable_workiq = os.environ.get("PANOPOCKETS_DISABLE_WORKIQ", "").strip().lower() in {
        "1",
        "true",
        "yes",
    }
    auto_poll = os.environ.get("PANOPOCKETS_AUTO_POLL", "1").strip().lower() not in {
        "0",
        "false",
        "no",
    }
    poll_tick_s = float(os.environ.get("PANOPOCKETS_POLL_TICK_SECONDS", "5.0"))
    cp_refresh_s = float(os.environ.get("PANOPOCKETS_CP_REFRESH_SECONDS", "60.0"))

    keystore = InMemoryKeyStore() if use_mem_ks else OSKeyringKeyStore()
    salt = keystore.get_or_create_install_salt("panopockets-vault")
    vault_manager = UserVaultManager(vault_dir, keystore)
    state_path = Path(state_path_env) if state_path_env else None

    if cp_url:
        if not pinned_root_env:
            raise RuntimeError(
                "PANOPOCKETS_CONTROL_PLANE_URL is set without PANOPOCKETS_PINNED_ROOT; "
                "refusing unpinned remote control-plane trust."
            )
        pinned_root_path = Path(pinned_root_env).expanduser()
        if not pinned_root_path.is_file():
            raise RuntimeError(f"Pinned control-plane root.json not found: {pinned_root_path}")
        pinned_root = load_pinned_root_meta(pinned_root_path)
        bm = BundleManager(
            trusted_root=pinned_root,
            current_daemon_version="0.1.0",
            expected_tenant_id=pinned_root.tenant_id,
            expected_environment=pinned_root.environment,
            provider=HttpControlPlaneProvider(cp_url),
            state_path=state_path,
        )
    elif pinned_root_env and release_dir_env:
        pinned_root = load_pinned_root_meta(Path(pinned_root_env))
        payload = load_release_from_dir(Path(release_dir_env))
        bm = BundleManager(
            trusted_root=pinned_root,
            current_daemon_version="0.1.0",
            expected_tenant_id=pinned_root.tenant_id,
            expected_environment=pinned_root.environment,
            provider=StaticControlPlaneProvider(payload),
            state_path=state_path,
        )
        bm.verify_and_activate(payload)
    elif environment == Environment.SANDBOX and bundle_dir.is_dir():
        ks_tuf = TUFKeyStore.initialize(tenant_id="acme-synth", environment=Environment.SANDBOX)
        pinned_root = ks_tuf.current_root_meta()
        pub = TUFLitePublisher(ks_tuf)
        rel = pub.publish_directory(bundle_dir)
        bm = BundleManager(
            trusted_root=pinned_root,
            current_daemon_version="0.1.0",
            expected_tenant_id="acme-synth",
            expected_environment=Environment.SANDBOX,
            provider=StaticControlPlaneProvider(rel.to_payload()),
            state_path=state_path,
        )
        bm.verify_and_activate(rel.to_payload())
    else:
        raise RuntimeError(
            "Control plane trust anchor required: set PANOPOCKETS_CONTROL_PLANE_URL + "
            "PANOPOCKETS_PINNED_ROOT (or PANOPOCKETS_BUNDLE_DIR in sandbox mode)."
        )

    workiq_provider: WorkIQMCPPolicyProxy | None = None
    if not disable_workiq and environment == Environment.SANDBOX:
        extra_wiq_env: dict[str, str] = {}
        chaos_mode = os.environ.get("WORKIQ_CHAOS_MODE", "").strip()
        if chaos_mode:
            extra_wiq_env["WORKIQ_CHAOS_MODE"] = chaos_mode
        workiq_provider = WorkIQMCPPolicyProxy(
            command=sys.executable,
            args=("-m", "panopockets.sandbox.mock_workiq_mcp"),
            policy=_build_workiq_policy_from_connectors(bm.get_config("connectors.yaml")),
            extra_env=extra_wiq_env,
        )

    sync_client = httpx.AsyncClient(timeout=15.0)
    return build_full_daemon_app(
        bundle_manager=bm,
        vault_manager=vault_manager,
        identity_provider=SandboxIdentityProvider(install_salt=salt),
        automation_auth=HttpAutomationAuthProvider(
            token_endpoint=f"{auth_url}/oauth/token",
            revoke_endpoint=f"{auth_url}/oauth/revoke",
            allowed_hosts=("127.0.0.1", "localhost"),
        ),
        sync_provider=HttpWorkfrontSyncProvider(sync_client, base_url=wf_url),
        deepagent_provider=HttpMainDeepAgentProvider(endpoint_url=da_url),
        workiq_provider=workiq_provider,
        lifecycle=lifecycle,
        ipc_token=ipc_token,
        environment=environment,
        sync_http_client=sync_client,
        auto_poll_enabled=auto_poll,
        poll_tick_interval_seconds=poll_tick_s,
        control_plane_refresh_interval_seconds=cp_refresh_s,
    )


def run_daemon(
    *,
    host: str = "127.0.0.1",
    port: int = 8765,
    uds: Path | None = None,
    ipc_token: str | None = None,
    lock_path: Path | None = None,
) -> None:
    """Run the locked single-worker Uvicorn daemon over loopback HTTP or 0600 UDS."""
    import uvicorn

    inject_corporate_tls()
    if uds is None and host.lower() not in LOOPBACK_HOSTS:
        raise ValueError(f"Refusing to bind daemon to non-loopback host {host!r}")

    effective_lock = lock_path
    if effective_lock is None:
        env_lock = os.environ.get("PANOPOCKETS_LOCK_PATH", "").strip()
        if env_lock:
            effective_lock = Path(env_lock)

    kwargs: dict[str, Any] = {}
    if effective_lock is not None:
        kwargs["lock_path"] = effective_lock
    if uds is not None:
        kwargs["socket_path"] = uds
    lifecycle = DaemonLifecycle(**kwargs)
    lifecycle.startup(acquire_lock=True)

    try:
        daemon_app = build_sandbox_app_from_env(ipc_token=ipc_token, lifecycle=lifecycle)

        if uds is not None:
            config = uvicorn.Config(
                daemon_app,
                uds=str(uds),
                workers=1,
                log_level="info",
            )
            server = uvicorn.Server(config)
            original_startup = server.startup

            async def _restricted_startup(sockets: Any = None) -> None:
                await original_startup(sockets=sockets)
                enforce_uds_socket_permissions(uds)

            server.startup = _restricted_startup  # type: ignore[method-assign]
            server.run()
        else:
            uvicorn.run(daemon_app, host=host, port=port, workers=1, log_level="info")
    except BaseException:
        lifecycle.instance_lock.release()
        raise


app = create_daemon_app()

__all__ = [
    "DEFAULT_ALLOWED_ORIGINS",
    "DEFAULT_SOCKET_PATH",
    "FORBIDDEN_QUERY_PARAMS",
    "LOOPBACK_HOSTS",
    "MAX_ATTACHMENT_BYTES",
    "MAX_MULTIPART_OVERHEAD_BYTES",
    "DaemonServices",
    "LocalRuntimeUnavailableError",
    "app",
    "build_full_daemon_app",
    "build_sandbox_app_from_env",
    "create_daemon_app",
    "run_daemon",
    "select_local_runtime",
]
