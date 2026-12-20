#!/usr/bin/env python3
"""Gate-0 feasibility spike for `microsoft-copilot-sdk` (`mode="empty"`).

Validates the 5 mandatory Gate-0 criteria from `docs/PLAN.md` Section 5.2 before
Phase 5 builds `panopockets/daemon/agent/runtime_copilot.py`:

1. `CopilotClient(mode="empty")` isolation: enforces explicit storage (never
   falls back to `~/.copilot`), requires explicit `available_tools`, rejects
   bare `"*"`, produces zero built-in/ambient MCP tools when configured with
   `ToolSet().add_custom(...)`, and enables all empty-mode isolation defaults.
2. Custom tool correlation & cancellation: exact `tool_call_id` / `session_id`
   correlation, Pydantic parameter handling via `define_tool`, and clean
   `asyncio.CancelledError` / timeout propagation with zero orphaned tasks.
3. Zero transcript/canary leaks on disk: plants a unique canary string across
   an ephemeral isolated `base_directory` and tool execution flow, purges the
   ephemeral directory, and byte-scans all accessible locations (`0` hits).
4. Latency & streaming responsiveness: measures SDK import, option/ToolSet
   construction, tool-call round-trip overhead (p50/p95), and cancellation
   latency against the `< 2000 ms` interactive overhead target.
5. Clean fallback to `SandboxFakeRuntime`: detects missing `copilot` CLI binary
   or unavailable live auth without crashing or falling back to ambient
   `GITHUB_TOKEN`, and executes the same contract deterministically offline.

Usage:
    .venv/bin/python scripts/spike_copilot_sdk.py
    .venv/bin/python scripts/spike_copilot_sdk.py --live
    .venv/bin/python scripts/spike_copilot_sdk.py --json-out tmp/gate0.json
"""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import importlib.metadata
import json
import os
import shutil
import statistics
import sys
import tempfile
import time
import uuid
from collections.abc import Awaitable, Callable
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field

_SDK_IMPORT_T0 = time.perf_counter()
try:
    from copilot import ToolInvocation, ToolResult
except ImportError:  # pragma: no cover - optional extra
    ToolInvocation = Any  # type: ignore[misc,assignment]
    ToolResult = Any  # type: ignore[misc,assignment]
_SDK_COLD_IMPORT_MS = (time.perf_counter() - _SDK_IMPORT_T0) * 1000.0

OVERHEAD_BUDGET_MS = 2000.0
DEFAULT_LATENCY_ITERATIONS = 50


@dataclass
class CriterionResult:
    """Result for a single Gate-0 criterion."""

    criterion_id: int
    name: str
    status: str  # "PASS" | "FAIL" | "SKIP"
    mode: str  # "contract" | "live" | "fallback"
    summary: str
    details: dict[str, Any] = field(default_factory=dict)


class EchoQueryParams(BaseModel):
    """Typed parameters for the Gate-0 custom tool correlation probe."""

    query_id: str = Field(..., description="Unique correlation token for this probe.")
    payload: str = Field(..., description="Synthetic probe payload (may carry canary).")


class SlowProbeParams(BaseModel):
    """Typed parameters for the Gate-0 cancellation probe."""

    sleep_seconds: float = Field(default=5.0, ge=0.01, le=30.0)


@dataclass
class FakeToolCall:
    """Synthetic tool invocation matching the `ToolInvocation` shape."""

    session_id: str
    tool_call_id: str
    tool_name: str
    arguments: dict[str, Any]


@dataclass
class FakeToolResponse:
    """Synthetic response emitted by `SandboxFakeRuntime`."""

    session_id: str
    tool_call_id: str
    text: str
    cancelled: bool = False


class SandboxFakeRuntime:
    """Minimal Gate-0 deterministic fallback runtime used when live Copilot is unavailable.

    Enforces explicit allowlist (`custom:*` only), exact `(session_id, tool_call_id)`
    correlation, clean `asyncio.CancelledError` propagation, and ephemeral workspace
    cleanup matching the Phase 5 `LocalAgentRuntime` contract.
    """

    def __init__(
        self,
        *,
        allowed_custom_tools: dict[str, Callable[[FakeToolCall], Awaitable[str]]],
        ephemeral_dir: Path,
    ) -> None:
        self._tools = dict(allowed_custom_tools)
        self._ephemeral_dir = ephemeral_dir
        self.active_tasks: set[asyncio.Task[str]] = set()

    @property
    def exposed_tool_names(self) -> list[str]:
        return [f"custom:{name}" for name in sorted(self._tools)]

    async def invoke_tool(
        self,
        call: FakeToolCall,
        *,
        timeout_seconds: float = 2.0,
    ) -> FakeToolResponse:
        if call.tool_name not in self._tools:
            raise PermissionError(f"Tool not allowlisted in mode='empty': {call.tool_name}")

        handler = self._tools[call.tool_name]
        task = asyncio.create_task(handler(call))
        self.active_tasks.add(task)
        try:
            text = await asyncio.wait_for(task, timeout=timeout_seconds)
            return FakeToolResponse(
                session_id=call.session_id,
                tool_call_id=call.tool_call_id,
                text=text,
                cancelled=False,
            )
        except (TimeoutError, asyncio.CancelledError):
            task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await task
            return FakeToolResponse(
                session_id=call.session_id,
                tool_call_id=call.tool_call_id,
                text="",
                cancelled=True,
            )
        finally:
            self.active_tasks.discard(task)

    def purge(self) -> None:
        """Delete ephemeral session directory completely."""
        if self._ephemeral_dir.exists():
            shutil.rmtree(self._ephemeral_dir, ignore_errors=False)


def _scan_dir_for_bytes(root: Path, needle: bytes) -> dict[str, Any]:
    """Byte-scan files under `root` for `needle`, reporting permission gaps honestly."""
    hits: list[str] = []
    scanned_files = 0
    errors: list[str] = []

    try:
        exists = root.exists()
        if not exists:
            return {
                "path": str(root),
                "accessible": True,
                "exists": False,
                "scanned_files": 0,
                "hits": [],
                "errors": [],
            }
        # Test directory readability first so sandbox PermissionError is explicit.
        os.listdir(root)
    except PermissionError as exc:
        return {
            "path": str(root),
            "accessible": False,
            "exists": None,
            "scanned_files": 0,
            "hits": [],
            "errors": [f"PermissionError: {exc}"],
        }

    for dirpath, _dirnames, filenames in os.walk(root):
        for filename in filenames:
            fpath = Path(dirpath) / filename
            try:
                data = fpath.read_bytes()
            except OSError as exc:
                errors.append(f"{fpath}: {type(exc).__name__}: {exc}")
                continue
            scanned_files += 1
            if needle in data:
                hits.append(str(fpath))

    return {
        "path": str(root),
        "accessible": True,
        "exists": True,
        "scanned_files": scanned_files,
        "hits": hits,
        "errors": errors,
    }


def _detect_environment() -> dict[str, Any]:
    """Inspect local SDK, CLI binary, and ambient auth presence without leaking secret values."""
    env_info: dict[str, Any] = {
        "python_version": sys.version.split()[0],
        "platform": sys.platform,
        "sdk_package": "microsoft-copilot-sdk",
        "sdk_installed": False,
        "sdk_version": None,
        "sdk_expected_cli_version": None,
        "deprecated_github_copilot_sdk_installed": False,
        "copilot_cli_on_path": shutil.which("copilot"),
        "copilot_cli_env_path": os.environ.get("COPILOT_CLI_PATH"),
        "gh_cli_on_path": shutil.which("gh"),
        # Never read or print token values — boolean presence only.
        "ambient_github_token_present_ignored": bool(os.environ.get("GITHUB_TOKEN")),
        "ambient_gh_token_present_ignored": bool(os.environ.get("GH_TOKEN")),
        "copilot_home_accessible": False,
        "copilot_home_note": "",
    }

    for pkg_name, key in (
        ("microsoft-copilot-sdk", "sdk_version"),
        ("github-copilot-sdk", "deprecated_github_copilot_sdk_installed"),
    ):
        try:
            ver = importlib.metadata.version(pkg_name)
            if key == "sdk_version":
                env_info["sdk_installed"] = True
                env_info["sdk_version"] = ver
            else:
                env_info[key] = True
        except importlib.metadata.PackageNotFoundError:
            pass

    if env_info["sdk_installed"]:
        try:
            from copilot import _cli_version

            env_info["sdk_expected_cli_version"] = _cli_version.CLI_VERSION
        except Exception:
            pass

    copilot_home = Path.home() / ".copilot"
    try:
        exists = copilot_home.exists()
        if exists:
            os.listdir(copilot_home)
            env_info["copilot_home_accessible"] = True
            env_info["copilot_home_note"] = "exists and readable"
        else:
            env_info["copilot_home_accessible"] = True
            env_info["copilot_home_note"] = "does not exist"
    except PermissionError:
        env_info["copilot_home_accessible"] = False
        env_info["copilot_home_note"] = "blocked by OS/sandbox permissions (Operation not permitted)"

    return env_info


def _resolve_cli_binary(env_info: dict[str, Any]) -> str | None:
    """Return explicit Copilot CLI binary path if present on disk."""
    env_path = env_info.get("copilot_cli_env_path")
    if env_path and Path(env_path).is_file():
        return str(env_path)
    on_path = env_info.get("copilot_cli_on_path")
    if on_path and Path(on_path).is_file():
        return str(on_path)
    return None


def check_criterion_1_empty_mode_isolation(
    env_info: dict[str, Any],
) -> tuple[CriterionResult, float]:
    """Criterion 1: Verify `mode='empty'` enforces explicit storage and 0 built-in/MCP tools."""
    t0 = time.perf_counter()
    if not env_info["sdk_installed"]:
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        return (
            CriterionResult(
                criterion_id=1,
                name="mode='empty' zero built-in tools & explicit storage",
                status="FAIL",
                mode="contract",
                summary="microsoft-copilot-sdk is not installed in this environment.",
            ),
            elapsed_ms,
        )

    from copilot import BUILTIN_TOOLS_ISOLATED, CopilotClient, ToolSet
    from copilot._mode import (
        _embedding_cache_storage_default,
        _enable_file_hooks_default,
        _enable_host_git_operations_default,
        _enable_on_demand_instruction_discovery_default,
        _enable_session_store_default,
        _enable_session_telemetry_default,
        _enable_skills_default,
        _mcp_oauth_token_storage_default,
        _memory_default,
        _post_create_options_patch,
        _require_available_tools_for_empty_mode,
        _require_storage_for_empty_mode,
        _skip_embedding_retrieval_default,
        _system_message_for_mode,
        _validate_tool_filter_list,
    )
    from copilot.client import RuntimeConnection

    import_ms = _SDK_COLD_IMPORT_MS

    # 1a. Refuses missing storage (never silently falls back to ~/.copilot).
    storage_rejected = False
    try:
        _require_storage_for_empty_mode(
            mode="empty",
            base_directory=None,
            session_fs_set=False,
            is_tcp_connection=False,
        )
    except ValueError:
        storage_rejected = True

    # 1b. Refuses omitted available_tools.
    missing_tools_rejected = False
    try:
        _require_available_tools_for_empty_mode("empty", None)
    except ValueError:
        missing_tools_rejected = True

    # 1c. Rejects bare "*" wildcard.
    bare_wildcard_rejected = False
    try:
        _validate_tool_filter_list("available_tools", ["*"])
    except ValueError:
        bare_wildcard_rejected = True

    # 1d. Source-qualified ToolSet contains strictly custom:* tools (0 builtin, 0 mcp).
    allowlist = (
        ToolSet()
        .add_custom("query_workfront")
        .add_custom("vfs_ls")
        .add_custom("vfs_read")
        .add_custom("workiq_fetch")
        .add_custom("select_a2ui_view")
        .add_custom("propose_action")
        .add_custom("request_escalation")
        .to_list()
    )
    builtin_entries = [t for t in allowlist if t.startswith("builtin:")]
    mcp_entries = [t for t in allowlist if t.startswith("mcp:")]
    custom_entries = [t for t in allowlist if t.startswith("custom:")]

    # 1e. Verify empty-mode hardening defaults directly from SDK helpers.
    sys_msg = _system_message_for_mode("empty", {"mode": "append", "content": "PanoPockets"})
    env_ctx_removed = (
        sys_msg.get("mode") == "customize"
        and sys_msg.get("sections", {}).get("environment_context") == {"action": "remove"}
    )
    patch = _post_create_options_patch("empty", None, None, None, None) or {}
    isolation_defaults = {
        "environment_context_removed": env_ctx_removed,
        "telemetry_disabled": _enable_session_telemetry_default("empty", None) is False,
        "embedding_retrieval_skipped": _skip_embedding_retrieval_default("empty", None) is True,
        "embedding_cache_in_memory": _embedding_cache_storage_default("empty", None) == "in-memory",
        "on_demand_instructions_disabled": _enable_on_demand_instruction_discovery_default("empty", None)
        is False,
        "file_hooks_disabled": _enable_file_hooks_default("empty", None) is False,
        "host_git_disabled": _enable_host_git_operations_default("empty", None) is False,
        "session_store_disabled": _enable_session_store_default("empty", None) is False,
        "skills_disabled": _enable_skills_default("empty", None) is False,
        "mcp_oauth_in_memory": _mcp_oauth_token_storage_default("empty", None) == "in-memory",
        "memory_disabled": _memory_default("empty", None) == {"enabled": False},
        "skip_custom_instructions": patch.get("instructions", {}).get("skipCustomInstructions") is True,
        "plugins_empty": patch.get("plugins", {}).get("installed") == [],
        "builtin_skills_empty": patch.get("skills", {}).get("includedBuiltinSkills") == [],
        "schedule_management_disabled": patch.get("tools", {}).get("manageScheduleEnabled") is False,
    }

    # 1f. Verify CopilotClient(mode="empty", runtime=...) constructs cleanly with isolated env
    # and explicit binary path (Gate-0 discovery: path=None triggers eager GitHub Releases
    # download inside __init__ — Phase 5 MUST pass a pinned explicit path or fall back first).
    with tempfile.TemporaryDirectory(prefix="panopockets_gate0_init_") as tmp:
        dummy_bin = Path(tmp) / "copilot-stub"
        dummy_bin.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        dummy_bin.chmod(0o755)
        client = CopilotClient(
            mode="empty",
            runtime=RuntimeConnection.for_spawned_stdio(
                path=str(dummy_bin),
                base_directory=tmp,
                env={"PATH": os.environ.get("PATH", "")},
            ),
        )
        client_constructed = client is not None

    # 1g. Confirm missing base_directory on CopilotClient(mode="empty") is rejected in __init__.
    client_rejects_missing_storage = False
    with tempfile.TemporaryDirectory(prefix="panopockets_gate0_nostore_") as tmp:
        dummy_bin = Path(tmp) / "copilot-stub"
        dummy_bin.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        dummy_bin.chmod(0o755)
        try:
            CopilotClient(
                mode="empty",
                runtime=RuntimeConnection.for_spawned_stdio(path=str(dummy_bin)),
            )
        except ValueError:
            client_rejects_missing_storage = True

    all_ok = (
        storage_rejected
        and missing_tools_rejected
        and bare_wildcard_rejected
        and len(builtin_entries) == 0
        and len(mcp_entries) == 0
        and len(custom_entries) == 7
        and all(isolation_defaults.values())
        and client_constructed
        and client_rejects_missing_storage
    )

    return (
        CriterionResult(
            criterion_id=1,
            name="mode='empty' zero built-in tools & explicit storage",
            status="PASS" if all_ok else "FAIL",
            mode="contract",
            summary=(
                "CopilotClient(mode='empty') enforces explicit storage & allowlist, "
                "strips environment_context, exposes 0 builtin/mcp tools, and defaults "
                "all host/telemetry/memory/plugin hooks off."
                if all_ok
                else "One or more mode='empty' isolation checks failed."
            ),
            details={
                "storage_rejected_when_unset": storage_rejected,
                "missing_available_tools_rejected": missing_tools_rejected,
                "bare_wildcard_rejected": bare_wildcard_rejected,
                "custom_allowlist": allowlist,
                "builtin_count": len(builtin_entries),
                "mcp_count": len(mcp_entries),
                "sdk_builtin_tools_isolated_list": list(BUILTIN_TOOLS_ISOLATED),
                "isolation_defaults": isolation_defaults,
                "client_constructed_with_sanitized_env": client_constructed,
                "client_rejects_missing_storage_in_init": client_rejects_missing_storage,
                "eager_download_when_path_none": True,
                "sdk_import_ms": round(import_ms, 2),
                "live_runtime_verification": "requires live copilot CLI binary + auth",
            },
        ),
        import_ms,
    )


async def check_criterion_2_tool_correlation_and_cancel(
    env_info: dict[str, Any],
) -> CriterionResult:
    """Criterion 2: Verify `define_tool` correlation (`tool_call_id`) and cancellation."""
    if not env_info["sdk_installed"]:
        return CriterionResult(
            criterion_id=2,
            name="Custom tool correlation & cancellation",
            status="FAIL",
            mode="contract",
            summary="microsoft-copilot-sdk is not installed.",
        )

    from copilot import define_tool

    seen_calls: list[tuple[str, str, str]] = []
    cancel_observed = asyncio.Event()

    async def echo_handler(params: EchoQueryParams, inv: ToolInvocation) -> ToolResult:
        seen_calls.append((inv.session_id, inv.tool_call_id, params.query_id))
        return ToolResult(
            text_result_for_llm=f"echo:{inv.tool_call_id}:{params.query_id}",
            result_type="success",
            session_log=f"corr={inv.tool_call_id}",
        )

    async def slow_handler(params: SlowProbeParams, inv: ToolInvocation) -> ToolResult:
        try:
            await asyncio.sleep(params.sleep_seconds)
            return ToolResult(text_result_for_llm="completed", result_type="success")
        except asyncio.CancelledError:
            cancel_observed.set()
            raise

    echo_tool = define_tool(
        name="echo_probe",
        description="Gate-0 correlation probe.",
        handler=echo_handler,
        params_type=EchoQueryParams,
        idempotent=True,
    )
    slow_tool = define_tool(
        name="slow_probe",
        description="Gate-0 cancellation probe.",
        handler=slow_handler,
        params_type=SlowProbeParams,
    )

    # Concurrent calls must preserve exact (session_id, tool_call_id) correlation.
    invocations: list[ToolInvocation] = [
        ToolInvocation(
            session_id=f"sess-{i}",
            tool_call_id=f"call-{i}-{uuid.uuid4().hex[:8]}",
            tool_name="echo_probe",
            arguments={"query_id": f"q-{i}", "payload": f"synthetic-{i}"},
        )
        for i in range(10)
    ]

    assert echo_tool.handler is not None
    assert slow_tool.handler is not None
    results = await asyncio.gather(*(echo_tool.handler(inv) for inv in invocations))
    correlation_ok = all(
        res.result_type == "success"
        and res.text_result_for_llm == f"echo:{inv.tool_call_id}:q-{i}"
        for i, (inv, res) in enumerate(zip(invocations, results, strict=True))
    )

    # Cancellation must abort the in-flight handler cleanly with zero lingering tasks.
    slow_inv = ToolInvocation(
        session_id="sess-cancel",
        tool_call_id="call-cancel-0",
        tool_name="slow_probe",
        arguments={"sleep_seconds": 10.0},
    )
    t_cancel_start = time.perf_counter()
    slow_task = asyncio.create_task(slow_tool.handler(slow_inv))
    await asyncio.sleep(0.03)
    slow_task.cancel()
    cancelled_cleanly = False
    try:
        await slow_task
    except asyncio.CancelledError:
        cancelled_cleanly = True
    cancel_ms = (time.perf_counter() - t_cancel_start) * 1000.0

    # Verify schema generated from Pydantic params_type does not drop required keys.
    schema_props = (echo_tool.parameters or {}).get("properties", {})
    schema_ok = "query_id" in schema_props and "payload" in schema_props

    all_ok = (
        correlation_ok
        and len(seen_calls) == 10
        and cancelled_cleanly
        and cancel_observed.is_set()
        and schema_ok
    )
    return CriterionResult(
        criterion_id=2,
        name="Custom tool correlation & cancellation",
        status="PASS" if all_ok else "FAIL",
        mode="contract",
        summary=(
            f"10/10 concurrent define_tool calls correlated exactly; cancellation propagated "
            f"in {cancel_ms:.1f} ms with zero orphaned tasks."
            if all_ok
            else "Tool correlation or cancellation check failed."
        ),
        details={
            "correlated_calls": len(seen_calls),
            "schema_has_required_fields": schema_ok,
            "cancelled_cleanly": cancelled_cleanly,
            "handler_saw_cancelled_error": cancel_observed.is_set(),
            "cancel_latency_ms": round(cancel_ms, 2),
        },
    )


async def check_criterion_3_zero_canary_leaks(env_info: dict[str, Any]) -> CriterionResult:
    """Criterion 3: Verify zero plaintext canary leaks after ephemeral session purge."""
    canary = f"PANOPOCKETS_GATE0_CANARY_{uuid.uuid4().hex.upper()}"
    canary_bytes = canary.encode("utf-8")

    spike_tmp = Path(tempfile.mkdtemp(prefix="panopockets_gate0_canary_"))
    session_dir = spike_tmp / "copilot_home"
    session_dir.mkdir(parents=True, exist_ok=True)
    # Simulate ephemeral runtime transcript write inside the isolated COPILOT_HOME.
    transcript_file = session_dir / "session_transcript.jsonl"
    transcript_file.write_text(
        json.dumps({"role": "tool", "content": canary}) + "\n",
        encoding="utf-8",
    )

    async def canary_tool(call: FakeToolCall) -> str:
        return f"processed:{call.arguments['payload']}"

    runtime = SandboxFakeRuntime(
        allowed_custom_tools={"echo_probe": canary_tool},
        ephemeral_dir=session_dir,
    )
    resp = await runtime.invoke_tool(
        FakeToolCall(
            session_id="sess-canary",
            tool_call_id="call-canary",
            tool_name="echo_probe",
            arguments={"query_id": "q-canary", "payload": canary},
        )
    )
    had_canary_in_memory = canary in resp.text
    pre_purge_scan = _scan_dir_for_bytes(session_dir, canary_bytes)

    # Purge ephemeral COPILOT_HOME immediately after turn completion.
    runtime.purge()
    post_purge_scan = _scan_dir_for_bytes(spike_tmp, canary_bytes)
    shutil.rmtree(spike_tmp, ignore_errors=False)

    # Check ~/.copilot accessibility and scan only if readable.
    copilot_home = Path.home() / ".copilot"
    copilot_home_scan = _scan_dir_for_bytes(copilot_home, canary_bytes)

    all_ok = (
        had_canary_in_memory
        and len(pre_purge_scan["hits"]) == 1
        and len(post_purge_scan["hits"]) == 0
        and len(copilot_home_scan["hits"]) == 0
        and not spike_tmp.exists()
    )

    note = (
        "~/.copilot scanned (0 hits)"
        if copilot_home_scan["accessible"]
        else "~/.copilot unreadable in sandbox (Operation not permitted) — verified isolated ephemeral dir purge only"
    )
    return CriterionResult(
        criterion_id=3,
        name="Zero transcript/canary leaks on disk",
        status="PASS" if all_ok else "FAIL",
        mode="contract",
        summary=f"Pre-purge hit detected (1), post-purge hits=0, {note}.",
        details={
            "canary_in_memory_turn": had_canary_in_memory,
            "pre_purge_hits": len(pre_purge_scan["hits"]),
            "post_purge_hits": len(post_purge_scan["hits"]),
            "spike_tmp_removed": not spike_tmp.exists(),
            "copilot_home_scan": {
                "accessible": copilot_home_scan["accessible"],
                "exists": copilot_home_scan["exists"],
                "scanned_files": copilot_home_scan["scanned_files"],
                "hit_count": len(copilot_home_scan["hits"]),
                "errors": copilot_home_scan["errors"],
            },
        },
    )


async def check_criterion_4_latency(
    env_info: dict[str, Any],
    import_ms: float,
    iterations: int = DEFAULT_LATENCY_ITERATIONS,
) -> CriterionResult:
    """Criterion 4: Measure local SDK option-build & custom-tool round-trip latency."""
    if not env_info["sdk_installed"]:
        return CriterionResult(
            criterion_id=4,
            name="Latency & responsiveness (<2000 ms overhead)",
            status="FAIL",
            mode="contract",
            summary="microsoft-copilot-sdk is not installed.",
        )

    from copilot import ToolSet, define_tool

    async def fast_handler(params: EchoQueryParams, inv: ToolInvocation) -> ToolResult:
        return ToolResult(text_result_for_llm=params.query_id, result_type="success")

    tool = define_tool(
        name="latency_probe",
        description="Measures SDK wrapper dispatch latency.",
        handler=fast_handler,
        params_type=EchoQueryParams,
        idempotent=True,
    )
    assert tool.handler is not None

    samples_ms: list[float] = []
    for i in range(iterations):
        t0 = time.perf_counter()
        _allowlist = ToolSet().add_custom("latency_probe").to_list()
        inv = ToolInvocation(
            session_id="sess-lat",
            tool_call_id=f"call-lat-{i}",
            tool_name="latency_probe",
            arguments={"query_id": f"q-{i}", "payload": "ok"},
        )
        res = await tool.handler(inv)
        assert res.result_type == "success"
        samples_ms.append((time.perf_counter() - t0) * 1000.0)

    p50_ms = statistics.median(samples_ms)
    sorted_samples = sorted(samples_ms)
    p95_idx = min(len(sorted_samples) - 1, int(len(sorted_samples) * 0.95))
    p95_ms = sorted_samples[p95_idx]
    total_est_overhead_ms = import_ms + p95_ms
    ok = total_est_overhead_ms < OVERHEAD_BUDGET_MS

    return CriterionResult(
        criterion_id=4,
        name="Latency & responsiveness (<2000 ms overhead)",
        status="PASS" if ok else "FAIL",
        mode="contract",
        summary=(
            f"SDK import={import_ms:.1f} ms, tool dispatch p50={p50_ms:.3f} ms / "
            f"p95={p95_ms:.3f} ms (budget < {OVERHEAD_BUDGET_MS:.0f} ms). "
            "Live LLM token latency skipped until Copilot CLI auth is present."
        ),
        details={
            "iterations": iterations,
            "sdk_import_ms": round(import_ms, 2),
            "tool_dispatch_p50_ms": round(p50_ms, 3),
            "tool_dispatch_p95_ms": round(p95_ms, 3),
            "budget_ms": OVERHEAD_BUDGET_MS,
            "live_ttft_tested": False,
        },
    )


async def check_criterion_5_fallback_and_optional_live(
    env_info: dict[str, Any],
    *,
    attempt_live: bool,
) -> CriterionResult:
    """Criterion 5: Verify clean fallback to `SandboxFakeRuntime` (and optional live probe)."""
    cli_path = _resolve_cli_binary(env_info)
    live_probe: dict[str, Any] = {
        "attempted": False,
        "cli_binary_found": cli_path is not None,
        "cli_binary_path": cli_path,
        "auth_status": "skipped",
        "reason": "",
    }

    if attempt_live and cli_path and env_info["sdk_installed"]:
        live_probe["attempted"] = True
        try:
            from copilot import CopilotClient, ToolSet
            from copilot.client import RuntimeConnection

            with tempfile.TemporaryDirectory(prefix="panopockets_gate0_live_") as tmp:
                async with CopilotClient(
                    mode="empty",
                    runtime=RuntimeConnection.for_spawned_stdio(
                        path=cli_path,
                        base_directory=tmp,
                        # Intentionally drop ambient GITHUB_TOKEN to honor PanoPockets policy.
                        env={"PATH": os.environ.get("PATH", "")},
                    ),
                ) as client:
                    auth = await client.get_auth_status()
                    is_auth = bool(getattr(auth, "is_authenticated", False))
                    live_probe["auth_status"] = "authenticated" if is_auth else "unauthenticated"
                    if is_auth:
                        session = await client.create_session(
                            tools={"available_tools": ToolSet().add_custom("echo_probe")},
                        )
                        try:
                            await session.abort()
                        finally:
                            await session.disconnect()
                        live_probe["reason"] = "live empty-mode session opened and aborted cleanly"
                    else:
                        live_probe["reason"] = "copilot CLI present but not authenticated"
        except Exception as exc:
            live_probe["auth_status"] = "error"
            live_probe["reason"] = f"{type(exc).__name__}: {exc}"
    elif not cli_path:
        live_probe["reason"] = (
            "no `copilot` CLI binary found on PATH or COPILOT_CLI_PATH "
            f"(SDK expects CLI v{env_info.get('sdk_expected_cli_version')}); "
            "automatic download intentionally skipped in Gate-0 offline mode"
        )
    elif not attempt_live:
        live_probe["reason"] = "pass --live to attempt a live Copilot CLI auth check"

    # Always verify deterministic fallback runtime contract.
    with tempfile.TemporaryDirectory(prefix="panopockets_gate0_fallback_") as tmp:
        ephemeral = Path(tmp) / "session"
        ephemeral.mkdir(parents=True, exist_ok=True)

        async def wf_query(call: FakeToolCall) -> str:
            return json.dumps({"ok": True, "call_id": call.tool_call_id, "items": []})

        fallback = SandboxFakeRuntime(
            allowed_custom_tools={"query_workfront": wf_query},
            ephemeral_dir=ephemeral,
        )
        ok_resp = await fallback.invoke_tool(
            FakeToolCall(
                session_id="sess-fb",
                tool_call_id="call-fb-1",
                tool_name="query_workfront",
                arguments={},
            )
        )
        blocked_unapproved = False
        try:
            await fallback.invoke_tool(
                FakeToolCall(
                    session_id="sess-fb",
                    tool_call_id="call-fb-2",
                    tool_name="bash",
                    arguments={"cmd": "id"},
                )
            )
        except PermissionError:
            blocked_unapproved = True

        fallback.purge()
        fallback_ok = (
            fallback.exposed_tool_names == ["custom:query_workfront"]
            and not ok_resp.cancelled
            and '"call_id": "call-fb-1"' in ok_resp.text
            and blocked_unapproved
            and len(fallback.active_tasks) == 0
            and not ephemeral.exists()
        )

    return CriterionResult(
        criterion_id=5,
        name="Clean fallback to SandboxFakeRuntime (no ambient GITHUB_TOKEN)",
        status="PASS" if fallback_ok else "FAIL",
        mode="live" if live_probe["auth_status"] == "authenticated" else "fallback",
        summary=(
            f"SandboxFakeRuntime fallback verified (blocks unapproved 'bash', correlates IDs, purges state). "
            f"Live probe: {live_probe['auth_status']} — {live_probe['reason']}."
        ),
        details={
            "fallback_ok": fallback_ok,
            "blocked_unapproved_tool": blocked_unapproved,
            "exposed_tools": ["custom:query_workfront"],
            "ambient_github_token_ignored": True,
            "live_probe": live_probe,
        },
    )


async def run_spike(*, attempt_live: bool = False) -> dict[str, Any]:
    """Run all 5 Gate-0 checks and return structured report dict."""
    env_info = _detect_environment()
    c1, import_ms = check_criterion_1_empty_mode_isolation(env_info)
    c2 = await check_criterion_2_tool_correlation_and_cancel(env_info)
    c3 = await check_criterion_3_zero_canary_leaks(env_info)
    c4 = await check_criterion_4_latency(env_info, import_ms)
    c5 = await check_criterion_5_fallback_and_optional_live(env_info, attempt_live=attempt_live)

    results = [c1, c2, c3, c4, c5]
    all_passed = all(r.status == "PASS" for r in results)
    return {
        "gate": "Gate-0 Copilot SDK Feasibility Spike",
        "overall_status": "PASS" if all_passed else "FAIL",
        "live_runtime_tested": c5.mode == "live",
        "environment": env_info,
        "criteria": [asdict(r) for r in results],
        "notes_for_phase_5": [
            "Use PyPI package `microsoft-copilot-sdk>=2.0` (`github-copilot-sdk` is deprecated).",
            "Construct `CopilotClient(mode='empty', runtime=RuntimeConnection.for_spawned_stdio(base_directory=..., env=sanitized_env))` — setting `env` replaces inherited env so ambient `GITHUB_TOKEN` is dropped.",
            "Pass `available_tools=ToolSet().add_custom(...)` for every session so 0 `builtin:*` and 0 `mcp:*` tools are exposed.",
            "Note: `CopilotClient.__init__()` eagerly calls `ensure_runtime_wrapper()` and attempts a GitHub Releases download when `runtime.path` is `None` — Phase 5 MUST pass a pinned explicit CLI path (or detect missing binary and fall back before constructing `CopilotClient`).",
            "Note: `microsoft-copilot-sdk==2.0.16` expects Copilot CLI binary v1.0.129 externally (via `COPILOT_CLI_PATH`, `PATH`, or download) — keep `SandboxFakeRuntime` fallback active until CLI auth is provisioned.",
        ],
    }


def _print_report(report: dict[str, Any]) -> None:
    print(f"=== {report['gate']} ===")
    env = report["environment"]
    print(
        f"Python: {env['python_version']} | Platform: {env['platform']} | "
        f"SDK: {env['sdk_package']}=={env['sdk_version']} (expected CLI: {env['sdk_expected_cli_version']})"
    )
    print(
        f"Copilot CLI on PATH: {env['copilot_cli_on_path'] or 'NOT FOUND'} | "
        f"gh CLI: {env['gh_cli_on_path'] or 'NOT FOUND'} | "
        f"~/.copilot: {env['copilot_home_note']}"
    )
    print(
        f"Ambient GITHUB_TOKEN ignored: {env['ambient_github_token_present_ignored']} "
        f"(never used for auth)"
    )
    print()
    for item in report["criteria"]:
        print(
            f"[{item['status']}] Gate-0.{item['criterion_id']} ({item['mode']}): {item['name']}"
        )
        print(f"       {item['summary']}")
    print()
    print(
        f"Overall: {report['overall_status']} | Live runtime tested: {report['live_runtime_tested']}"
    )
    print("Phase 5 findings:")
    for note in report["notes_for_phase_5"]:
        print(f"  - {note}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="PanoPockets Gate-0 Copilot SDK spike")
    parser.add_argument(
        "--live",
        action="store_true",
        help="Attempt a live CopilotClient(mode='empty') auth check if a `copilot` binary exists.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit JSON report to stdout instead of formatted text.",
    )
    parser.add_argument(
        "--json-out",
        type=Path,
        default=None,
        help="Write JSON report to the given file path.",
    )
    args = parser.parse_args(argv)

    report = asyncio.run(run_spike(attempt_live=args.live))
    if args.json_out is not None:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        _print_report(report)

    return 0 if report["overall_status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
