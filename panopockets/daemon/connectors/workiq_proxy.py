"""Python MCP Policy Proxy wrapping pinned @microsoft/workiq (or mock_workiq_mcp.py).

Enforces PLAN.md Section 8.1 security invariants:
- Bans runtime `npx -y @microsoft/workiq mcp` downloads unconditionally.
- Propagates corporate TLS CA certs (`NODE_EXTRA_CA_CERTS`) while stripping ambient CLI auth.
- Enforces read-only tool allowlist (`get_schema`, `fetch`, `ask`) and blocks all write tools.
- Enforces OData collection allowlist, `$top <= 25`, `$select` cap, and body truncation.
- Detects semantic error-in-200 payloads and Entra Conditional Access re-auth challenges.
- Isolates crashes behind a Lane-7 circuit breaker with bounded auto-restart.
- Stamps every returned ProvenanceChunk with `source=M365_WORKIQ, trusted=False`.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import os
import re
import time
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

from panopockets.common.crypto import generate_csprng_hex, sha256_hex
from panopockets.common.models import (
    DataClassification,
    DelegatedToken,
    ProvenanceChunk,
    TaintSource,
    WorkIQQueryResult,
)
from panopockets.common.tls import build_subprocess_tls_env

_IDENT_RE = re.compile(r"^[A-Za-z0-9_]+$")
_REAUTH_MARKERS: tuple[str, ...] = (
    "aadsts50076",
    "aadsts50079",
    "aadsts53003",
    "conditional access",
    "interaction_required",
    "needs_reauth",
    "mfa",
)


class WorkIQPolicyError(PermissionError):
    """Raised when a Work IQ invocation violates read-only or OData policy."""


class WorkIQLaunchError(RuntimeError):
    """Raised when attempting an unsafe MCP launch (e.g. npx -y or digest mismatch)."""


class WorkIQCircuitOpenError(RuntimeError):
    """Raised when the Work IQ MCP circuit breaker is open after repeated failures."""


@dataclass(frozen=True)
class WorkIQPolicyConfig:
    """Policy rules enforced by WorkIQMCPPolicyProxy (mirrors connectors.yaml)."""

    enabled: bool = True
    allowed_tools: tuple[str, ...] = ("get_schema", "fetch", "ask")
    blocked_tools: tuple[str, ...] = (
        "create_entity",
        "update_entity",
        "delete_entity",
        "do_action",
        "call_function",
    )
    allowed_odata_collections: tuple[str, ...] = (
        "messages",
        "events",
        "chats",
        "driveItems",
        "sites",
        "people",
    )
    max_top: int = 25
    max_select_fields: int = 12
    max_response_bytes: int = 32768
    request_timeout_seconds: float = 15.0
    max_consecutive_failures: int = 3
    circuit_reset_seconds: float = 30.0
    max_question_chars: int = 1000
    extra_ca_certs: str | None = None
    expected_artifact_sha256: str | None = None
    artifact_path: Path | None = None
    base_env: Mapping[str, str] = field(default_factory=dict)


def _validate_launch_command(command: str, args: tuple[str, ...]) -> None:
    cmd_name = Path(command).name.lower()
    if cmd_name in ("npx", "npx.cmd", "pnpx", "bunx"):
        raise WorkIQLaunchError(
            f"Runtime package download via {command!r} is strictly banned (use pinned build)"
        )
    joined = " ".join((command, *args)).lower()
    if "npx -y" in joined or "npx --yes" in joined:
        raise WorkIQLaunchError("Runtime 'npx -y' Work IQ launch is strictly banned")


def _verify_artifact_digest(config: WorkIQPolicyConfig) -> None:
    if not config.expected_artifact_sha256:
        return
    if config.artifact_path is None or not config.artifact_path.is_file():
        raise WorkIQLaunchError("Pinned Work IQ artifact path is missing")
    actual = sha256_hex(config.artifact_path.read_bytes())
    if actual != config.expected_artifact_sha256.lower():
        raise WorkIQLaunchError(
            f"Work IQ artifact SHA-256 mismatch: expected {config.expected_artifact_sha256}, "
            f"got {actual}"
        )


def _extract_odata_collection(odata_path: str) -> str:
    cleaned = odata_path.strip()
    if not cleaned or ".." in cleaned or "\\" in cleaned or "\x00" in cleaned:
        raise WorkIQPolicyError(f"Unsafe OData path rejected: {odata_path!r}")
    if "://" in cleaned or "?" in cleaned or "#" in cleaned:
        raise WorkIQPolicyError(
            f"OData path must be a relative collection path without scheme/query: {odata_path!r}"
        )
    rel = cleaned.lstrip("/")
    first_seg = rel.split("/", 1)[0]
    if "(" in first_seg:
        first_seg = first_seg.split("(", 1)[0]
    return first_seg


def _extract_mcp_text(result: Any) -> str:
    parts: list[str] = []
    content = getattr(result, "content", None) or []
    for item in content:
        text = getattr(item, "text", None)
        if text is not None:
            parts.append(str(text))
    if parts:
        return "\n".join(parts)
    structured = getattr(result, "structuredContent", None)
    if structured is not None:
        return json.dumps(structured)
    return ""


def _detect_reauth(payload: dict[str, Any], raw_text: str) -> bool:
    err = payload.get("error")
    if isinstance(err, dict) and err.get("needs_reauth") is True:
        return True
    lower = raw_text.lower()
    return any(marker in lower for marker in _REAUTH_MARKERS)


def _truncate_utf8(text: str, max_bytes: int) -> tuple[str, bool]:
    raw = text.encode("utf-8")
    if len(raw) <= max_bytes:
        return text, False
    truncated = raw[:max_bytes].decode("utf-8", errors="ignore")
    return truncated, True


def _redact_and_cap_data(
    data: dict[str, Any],
    max_bytes: int,
) -> tuple[dict[str, Any], bool]:
    rendered = json.dumps(data, ensure_ascii=False)
    if len(rendered.encode("utf-8")) <= max_bytes:
        return data, False
    # Truncate long string fields inside value/citations deterministically.
    snippet, _ = _truncate_utf8(rendered, max(256, max_bytes - 128))
    return {
        "ok": data.get("ok", True),
        "truncated": True,
        "original_bytes": len(rendered.encode("utf-8")),
        "max_response_bytes": max_bytes,
        "preview": snippet,
    }, True


class WorkIQMCPPolicyProxy:
    """Supervised stdio MCP Policy Proxy implementing the WorkIQProvider port (Lane 7)."""

    def __init__(
        self,
        *,
        command: str,
        args: tuple[str, ...] = (),
        policy: WorkIQPolicyConfig | None = None,
        extra_env: Mapping[str, str] | None = None,
    ) -> None:
        self._policy = policy or WorkIQPolicyConfig()
        _validate_launch_command(command, args)
        if self._policy.enabled:
            _verify_artifact_digest(self._policy)

        self._command = command
        self._args = args
        self._extra_env = dict(extra_env or {})

        self._io_lock = asyncio.Lock()
        self._supervisor_task: asyncio.Task[None] | None = None
        self._stop_event: asyncio.Event | None = None
        self._session: ClientSession | None = None
        self._started = False

        self._consecutive_failures = 0
        self._circuit_open_until: float = 0.0

    @property
    def policy(self) -> WorkIQPolicyConfig:
        return self._policy

    def update_policy(self, policy: WorkIQPolicyConfig) -> None:
        """Hot-update policy configuration from a newly verified control-plane bundle."""
        if policy.enabled:
            _verify_artifact_digest(policy)
        self._policy = policy

    async def set_sandbox_persona(self, persona: str | None) -> None:
        """Terminate any live stdio child and rebind WORKIQ_SANDBOX_PERSONA for account switches."""
        async with self._io_lock:
            await self._stop_unlocked()
            if persona:
                self._extra_env["WORKIQ_SANDBOX_PERSONA"] = persona
            else:
                self._extra_env.pop("WORKIQ_SANDBOX_PERSONA", None)
            self._consecutive_failures = 0
            self._circuit_open_until = 0.0

    @property
    def circuit_is_open(self) -> bool:
        return self._circuit_open_until > time.monotonic()

    def _build_env(self) -> dict[str, str]:
        base = self._policy.base_env or os.environ
        return build_subprocess_tls_env(
            base_env=base,
            extra_ca_certs=self._policy.extra_ca_certs,
            extra_env=self._extra_env,
            strip_ambient_auth=True,
        )

    def _assert_circuit_closed(self) -> None:
        if self.circuit_is_open:
            remaining = self._circuit_open_until - time.monotonic()
            raise WorkIQCircuitOpenError(
                f"Work IQ MCP circuit breaker open ({remaining:.1f}s remaining)"
            )

    def _record_success(self) -> None:
        self._consecutive_failures = 0
        self._circuit_open_until = 0.0

    def _record_failure(self) -> None:
        self._consecutive_failures += 1
        if self._consecutive_failures >= self._policy.max_consecutive_failures:
            self._circuit_open_until = time.monotonic() + self._policy.circuit_reset_seconds

    async def _run_session_supervisor(
        self,
        params: StdioServerParameters,
        ready_fut: asyncio.Future[ClientSession],
        stop_evt: asyncio.Event,
    ) -> None:
        """Own stdio_client + ClientSession enter/exit inside a single asyncio Task (anyio-safe)."""
        try:
            async with (
                stdio_client(params) as (read_stream, write_stream),
                ClientSession(read_stream, write_stream) as session,
            ):
                await session.initialize()
                if not ready_fut.done():
                    ready_fut.set_result(session)
                await stop_evt.wait()
        except asyncio.CancelledError:
            if not ready_fut.done():
                ready_fut.cancel()
            raise
        except BaseException as exc:
            if not ready_fut.done():
                ready_fut.set_exception(exc)
        finally:
            self._session = None
            self._started = False

    async def start(self) -> None:
        async with self._io_lock:
            await self._start_unlocked()

    async def _start_unlocked(self) -> None:
        if not self._policy.enabled:
            await self._stop_unlocked()
            raise WorkIQPolicyError("Work IQ MCP connector is disabled by signed policy")
        if (
            self._started
            and self._session is not None
            and self._supervisor_task is not None
            and not self._supervisor_task.done()
        ):
            return
        await self._stop_unlocked()
        _validate_launch_command(self._command, self._args)
        _verify_artifact_digest(self._policy)

        params = StdioServerParameters(
            command=self._command,
            args=list(self._args),
            env=self._build_env(),
        )
        loop = asyncio.get_running_loop()
        ready_fut: asyncio.Future[ClientSession] = loop.create_future()
        stop_evt = asyncio.Event()
        task = loop.create_task(
            self._run_session_supervisor(params, ready_fut, stop_evt),
            name="panopockets-workiq-mcp-supervisor",
        )
        self._supervisor_task = task
        self._stop_event = stop_evt
        try:
            session = await asyncio.wait_for(
                ready_fut,
                timeout=self._policy.request_timeout_seconds,
            )
        except BaseException:
            await self._stop_unlocked()
            raise
        self._session = session
        self._started = True

    async def stop(self) -> None:
        async with self._io_lock:
            await self._stop_unlocked()

    async def _stop_unlocked(self) -> None:
        task = self._supervisor_task
        stop_evt = self._stop_event
        self._supervisor_task = None
        self._stop_event = None
        self._session = None
        self._started = False
        if stop_evt is not None:
            stop_evt.set()
        if task is not None:
            if not task.done():
                try:
                    await asyncio.wait_for(asyncio.shield(task), timeout=5.0)
                except (TimeoutError, asyncio.CancelledError):
                    task.cancel()
                    with contextlib.suppress(BaseException):
                        await task
                except BaseException:
                    pass
            else:
                with contextlib.suppress(BaseException):
                    task.exception()

    async def health_check(self) -> bool:
        if not self._policy.enabled or self.circuit_is_open:
            return False
        async with self._io_lock:
            if not self._started or self._session is None:
                return False
            try:
                await asyncio.wait_for(
                    self._session.list_tools(),
                    timeout=min(5.0, self._policy.request_timeout_seconds),
                )
                return True
            except Exception:
                return False

    def _validate_tool_name(self, tool_name: str) -> None:
        if tool_name in self._policy.blocked_tools:
            raise WorkIQPolicyError(
                f"Write/mutating Work IQ tool {tool_name!r} is strictly blocked in read-only v1"
            )
        if tool_name not in self._policy.allowed_tools:
            raise WorkIQPolicyError(
                f"Work IQ tool {tool_name!r} is not on the read-only allowlist"
            )

    def _build_provenance(
        self,
        *,
        tool_name: str,
        resource_id: str,
        principal_id: str,
        content_text: str,
        truncated: bool,
    ) -> ProvenanceChunk:
        capped, _ = _truncate_utf8(content_text, self._policy.max_response_bytes)
        return ProvenanceChunk(
            chunk_id=f"workiq-{generate_csprng_hex(16)[:12]}",
            source=TaintSource.M365_WORKIQ,
            resource_id=resource_id,
            principal_id=principal_id,
            classification=DataClassification.INTERNAL,
            fetched_at=datetime.now(UTC),
            trusted=False,  # ALL Work IQ outputs are untrusted external content.
            content=capped,
            metadata={"tool_name": tool_name, "truncated": truncated},
            sha256=sha256_hex(capped.encode("utf-8")),
        )

    async def call_tool_raw(
        self,
        tool_name: str,
        arguments: dict[str, Any],
        *,
        token: DelegatedToken,
        resource_id: str | None = None,
    ) -> WorkIQQueryResult:
        """Enforce policy, invoke MCP tool with crash isolation, and return tainted result."""
        if not self._policy.enabled:
            raise WorkIQPolicyError("Work IQ MCP connector is disabled by signed policy")
        self._validate_tool_name(tool_name)
        if token.is_expired():
            raise PermissionError("Delegated token for Work IQ has expired")
        self._assert_circuit_closed()

        async with self._io_lock:
            if (
                not self._started
                or self._session is None
                or self._supervisor_task is None
                or self._supervisor_task.done()
            ):
                try:
                    await self._start_unlocked()
                except Exception as exc:
                    self._record_failure()
                    raise WorkIQCircuitOpenError(
                        f"Failed to start Work IQ MCP subprocess: {exc}"
                    ) from exc

            assert self._session is not None
            try:
                raw_result = await asyncio.wait_for(
                    self._session.call_tool(tool_name, arguments),
                    timeout=self._policy.request_timeout_seconds,
                )
            except Exception as exc:
                self._record_failure()
                await self._stop_unlocked()
                return WorkIQQueryResult(
                    tool_name=tool_name,
                    data={"ok": False, "error": {"code": "SubprocessFailure", "message": str(exc)}},
                    provenance=(),
                    needs_reauth=False,
                    error_message=f"Work IQ MCP call failed (subprocess reset): {exc}",
                )

        raw_text = _extract_mcp_text(raw_result)
        if getattr(raw_result, "isError", False):
            self._record_failure()
            return WorkIQQueryResult(
                tool_name=tool_name,
                data={"ok": False, "raw": raw_text[:1024]},
                provenance=(),
                needs_reauth=False,
                error_message=raw_text[:512] or "MCP tool returned isError=True",
            )

        try:
            parsed = json.loads(raw_text) if raw_text else {}
            if not isinstance(parsed, dict):
                parsed = {"ok": True, "value": parsed}
        except json.JSONDecodeError:
            parsed = {"ok": True, "raw": raw_text}

        capped_data, was_truncated = _redact_and_cap_data(parsed, self._policy.max_response_bytes)
        needs_reauth = _detect_reauth(parsed, raw_text)
        semantic_error = (parsed.get("ok") is False) or ("error" in parsed and parsed["error"])

        if needs_reauth:
            err_msg = "Microsoft Entra Conditional Access requires interactive re-authentication."
            if isinstance(parsed.get("error"), dict) and parsed["error"].get("message"):
                err_msg = str(parsed["error"]["message"])
            return WorkIQQueryResult(
                tool_name=tool_name,
                data=capped_data,
                provenance=(),
                needs_reauth=True,
                error_message=err_msg,
            )

        if semantic_error:
            err_msg = "Semantic error returned in HTTP-200 MCP response"
            if isinstance(parsed.get("error"), dict) and parsed["error"].get("message"):
                err_msg = str(parsed["error"]["message"])
            return WorkIQQueryResult(
                tool_name=tool_name,
                data=capped_data,
                provenance=(),
                needs_reauth=False,
                error_message=err_msg,
            )

        self._record_success()
        chunk = self._build_provenance(
            tool_name=tool_name,
            resource_id=resource_id or f"workiq:{tool_name}",
            principal_id=token.principal_opaque_id,
            content_text=json.dumps(capped_data, ensure_ascii=False),
            truncated=was_truncated,
        )
        return WorkIQQueryResult(
            tool_name=tool_name,
            data=capped_data,
            provenance=(chunk,),
            needs_reauth=False,
            error_message=None,
        )

    async def get_schema(
        self,
        entity: str,
        *,
        token: DelegatedToken,
    ) -> WorkIQQueryResult:
        if entity not in self._policy.allowed_odata_collections:
            raise WorkIQPolicyError(
                f"Entity collection {entity!r} is not on the Work IQ allowlist"
            )
        return await self.call_tool_raw(
            "get_schema",
            {"entity": entity},
            token=token,
            resource_id=f"workiq:schema:{entity}",
        )

    async def fetch(
        self,
        odata_path: str,
        *,
        token: DelegatedToken,
        select: tuple[str, ...] = (),
        top: int = 10,
    ) -> WorkIQQueryResult:
        collection = _extract_odata_collection(odata_path)
        if collection not in self._policy.allowed_odata_collections:
            raise WorkIQPolicyError(
                f"OData collection {collection!r} is not on the Work IQ allowlist"
            )
        if top < 1:
            raise WorkIQPolicyError("OData $top must be >= 1")
        capped_top = min(top, self._policy.max_top)

        if len(select) > self._policy.max_select_fields:
            raise WorkIQPolicyError(
                f"OData $select exceeds max_select_fields ({self._policy.max_select_fields})"
            )
        for field_name in select:
            if not _IDENT_RE.match(field_name):
                raise WorkIQPolicyError(f"Unsafe OData $select identifier: {field_name!r}")

        args: dict[str, Any] = {
            "odata_path": odata_path.strip(),
            "select": ",".join(select),
            "top": capped_top,
        }
        return await self.call_tool_raw(
            "fetch",
            args,
            token=token,
            resource_id=f"workiq:{odata_path.strip().lstrip('/')}",
        )

    async def ask(
        self,
        question: str,
        *,
        token: DelegatedToken,
    ) -> WorkIQQueryResult:
        trimmed = question.strip()
        if not trimmed:
            raise WorkIQPolicyError("Work IQ question cannot be empty")
        if len(trimmed) > self._policy.max_question_chars:
            trimmed = trimmed[: self._policy.max_question_chars]
        return await self.call_tool_raw(
            "ask",
            {"question": trimmed},
            token=token,
            resource_id=f"workiq:ask:{sha256_hex(trimmed.encode())[:12]}",
        )
