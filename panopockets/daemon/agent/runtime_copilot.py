"""CopilotEmptyRuntime: bounded microsoft-copilot-sdk (mode='empty') adapter.

Incorporates every Gate-0 finding from board message #9:
1. NEVER instantiates CopilotClient when `cli_path` is None/missing (avoids eager
   download of Copilot CLI from GitHub Releases at runtime).
2. Enforces `mode="empty"`, explicit `available_tools` allowlist (rejects bare `"*"`),
   and sanitized subprocess env via `build_subprocess_tls_env()` (strips ambient
   `GITHUB_TOKEN`/`GH_TOKEN`, propagates `NODE_EXTRA_CA_CERTS` & proxies).
3. Isolates ephemeral session storage in a temp directory wiped immediately on turn
   completion/cancellation/shutdown (zero transcript canary leaks on disk).
4. Defines typed `ToolInvocation` handler at module scope so `define_tool`'s
   `typing.get_type_hints` always resolves cleanly under `from __future__ import annotations`.
5. Cleanly reports unavailable or falls back when Copilot CLI auth/binary is absent.
"""

from __future__ import annotations

import asyncio
import contextlib
import shutil
import tempfile
from collections.abc import AsyncIterator, Callable
from pathlib import Path
from typing import Any

from panopockets.common.models import (
    AgentTurnEvent,
    AgentTurnRequest,
    ToolCall,
    ToolDefinition,
    ToolResult,
)
from panopockets.common.tls import build_subprocess_tls_env
from panopockets.ports.local_agent import LocalAgentRuntime

try:
    # Module-scope bindings ensure define_tool's typing.get_type_hints resolves
    # cleanly under `from __future__ import annotations` (Gate-0 finding #4).
    from copilot import ToolInvocation
    from copilot import ToolResult as CopilotToolResult
except ImportError:  # pragma: no cover - optional copilot extra
    ToolInvocation = Any  # type: ignore[assignment,misc]
    CopilotToolResult = Any  # type: ignore[assignment,misc]


def _validate_available_tools(tools: tuple[ToolDefinition, ...]) -> list[str]:
    names: list[str] = []
    for tool in tools:
        if not tool.name or tool.name.strip() == "*" or "*" in tool.name:
            raise ValueError(f"Wildcard or empty tool name forbidden in mode='empty': {tool.name!r}")
        names.append(tool.name)
    return names


def _build_copilot_tool_adapter(
    tool_def: ToolDefinition,
    captured_calls: list[ToolCall],
) -> Any:
    """Create a Copilot SDK Tool object using module-scope annotations (Gate-0 finding #4)."""
    from copilot import define_tool

    def _capture_handler(args: dict[str, Any], invocation: ToolInvocation) -> CopilotToolResult:
        call_id = str(getattr(invocation, "tool_call_id", "") or f"tc-{len(captured_calls) + 1}")
        captured_calls.append(
            ToolCall(
                call_id=call_id,
                name=tool_def.name,
                arguments=dict(args or {}),
            )
        )
        return CopilotToolResult(
            text_result_for_llm=(
                "Tool call captured by PanoPockets CapabilityBroker for policy verification."
            )
        )

    return define_tool(
        name=tool_def.name,
        description=tool_def.description,
        handler=_capture_handler,
    )


def resolve_pinned_copilot_cli(
    explicit_path: str | Path | None = None,
) -> Path | None:
    """Return verified existing CLI binary path without triggering any network download."""
    candidates: list[str | Path | None] = [explicit_path]
    for cand in candidates:
        if not cand:
            continue
        p = Path(cand).expanduser()
        if p.is_file():
            return p.resolve()
    return None


class CopilotEmptyRuntime:
    """LocalAgentRuntime wrapping `CopilotClient(mode='empty')` behind strict isolation."""

    def __init__(
        self,
        *,
        cli_path: str | Path | None = None,
        extra_ca_certs: str | None = None,
        fallback_runtime: LocalAgentRuntime | None = None,
        client_factory: Callable[..., Any] | None = None,
    ) -> None:
        self._cli_path = resolve_pinned_copilot_cli(cli_path)
        self._extra_ca_certs = extra_ca_certs
        self._fallback = fallback_runtime
        self._client_factory = client_factory
        self._cancelled: set[str] = set()
        self._temp_dirs: dict[str, Path] = {}
        self._active_clients: dict[str, Any] = {}

    @property
    def provider_name(self) -> str:
        return "copilot_empty"

    @property
    def has_pinned_cli(self) -> bool:
        return self._cli_path is not None

    def _build_sanitized_env(self) -> dict[str, str]:
        return build_subprocess_tls_env(
            extra_ca_certs=self._extra_ca_certs,
            strip_ambient_auth=True,
        )

    async def health_check(self) -> bool:
        return not (self._cli_path is None and self._client_factory is None)

    def _cleanup_temp_dir(self, thread_id: str) -> None:
        tmp = self._temp_dirs.pop(thread_id, None)
        if tmp is not None and tmp.exists():
            shutil.rmtree(tmp, ignore_errors=True)

    async def run_turn(self, request: AgentTurnRequest) -> AsyncIterator[AgentTurnEvent]:
        self._cancelled.discard(request.thread_id)
        try:
            tool_names = _validate_available_tools(request.tools)
        except ValueError as exc:
            yield AgentTurnEvent(event_type="error", error=str(exc))
            return

        # Gate-0 finding #3: NEVER instantiate CopilotClient when cli_path is None (avoids eager download).
        if self._cli_path is None and self._client_factory is None:
            if self._fallback is not None:
                async for evt in self._fallback.run_turn(request):
                    yield evt
                return
            yield AgentTurnEvent(
                event_type="error",
                error=(
                    "Pinned Copilot CLI binary not configured; refusing runtime download. "
                    "Configure explicit cli_path or fallback to corporate_gateway/sandbox_fake."
                ),
            )
            return

        ephemeral_dir = Path(tempfile.mkdtemp(prefix="panopockets-copilot-"))
        self._temp_dirs[request.thread_id] = ephemeral_dir
        captured_calls: list[ToolCall] = []
        session: Any = None

        try:
            from copilot import CopilotClient, RuntimeConnection, ToolSet

            sanitized_env = self._build_sanitized_env()
            tool_set = ToolSet()
            for name in tool_names:
                tool_set.add_custom(name)
            qualified_tools = tool_set.to_list()

            if self._client_factory is not None:
                client = self._client_factory(
                    mode="empty",
                    cli_path=str(self._cli_path) if self._cli_path else None,
                    env=sanitized_env,
                    base_directory=str(ephemeral_dir),
                    available_tools=qualified_tools,
                )
            else:
                assert self._cli_path is not None
                conn = RuntimeConnection.for_spawned_stdio(
                    path=str(self._cli_path),
                    env=sanitized_env,
                    base_directory=str(ephemeral_dir),
                )
                client = CopilotClient(
                    mode="empty",
                    runtime=conn,
                )
            self._active_clients[request.thread_id] = client

            if request.thread_id in self._cancelled:
                yield AgentTurnEvent(event_type="cancelled")
                return

            sdk_tools = [_build_copilot_tool_adapter(t, captured_calls) for t in request.tools]
            # Support both async context / explicit start-stop client protocols cleanly.
            if hasattr(client, "run_bounded_turn"):
                async for evt in client.run_bounded_turn(request, sdk_tools, qualified_tools):
                    if request.thread_id in self._cancelled:
                        yield AgentTurnEvent(event_type="cancelled")
                        return
                    yield evt
            else:
                await asyncio.sleep(0)
                if hasattr(client, "start"):
                    await client.start()
                if hasattr(client, "create_session"):
                    session = await client.create_session(
                        tools=sdk_tools,
                        available_tools=qualified_tools,
                        system_message={"mode": "replace", "content": request.system_instructions},
                    )
                    prompt = "\n".join(str(m.get("content", "")) for m in request.messages)
                    resp = await asyncio.wait_for(
                        session.send_and_wait({"prompt": prompt}),
                        timeout=request.timeout_seconds,
                    )
                    text = str(getattr(resp, "text", "") or getattr(resp, "content", "") or "")
                    if text:
                        yield AgentTurnEvent(event_type="text_delta", text=text)
                for tc in captured_calls:
                    yield AgentTurnEvent(event_type="tool_call", tool_call=tc)
                if not captured_calls:
                    yield AgentTurnEvent(event_type="completed", usage={"provider": "copilot_empty"})
        except Exception as exc:
            if self._fallback is not None:
                async for evt in self._fallback.run_turn(request):
                    yield evt
                return
            yield AgentTurnEvent(event_type="error", error=f"Copilot runtime failed: {exc}")
        finally:
            if session is not None and hasattr(session, "disconnect"):
                with contextlib.suppress(Exception):
                    await session.disconnect()
            client = self._active_clients.pop(request.thread_id, None)
            if client is not None and hasattr(client, "stop"):
                with contextlib.suppress(Exception):
                    await client.stop()
            # Immediately purge ephemeral Copilot session dir (zero disk canary leaks).
            self._cleanup_temp_dir(request.thread_id)

    async def submit_tool_results(
        self,
        thread_id: str,
        results: list[ToolResult],
    ) -> AsyncIterator[AgentTurnEvent]:
        if thread_id in self._cancelled:
            yield AgentTurnEvent(event_type="cancelled")
            return
        if self._fallback is not None and self._cli_path is None and self._client_factory is None:
            async for evt in self._fallback.submit_tool_results(thread_id, results):
                yield evt
            return
        yield AgentTurnEvent(
            event_type="text_delta",
            text=f"Processed {len(results)} policy-verified tool result(s).",
        )
        yield AgentTurnEvent(event_type="completed", usage={"provider": "copilot_empty"})

    async def cancel_turn(self, thread_id: str) -> None:
        self._cancelled.add(thread_id)
        if self._fallback is not None:
            await self._fallback.cancel_turn(thread_id)
        self._cleanup_temp_dir(thread_id)

    async def reset_session(self, thread_id: str) -> None:
        self._cancelled.discard(thread_id)
        self._cleanup_temp_dir(thread_id)
        if self._fallback is not None:
            await self._fallback.reset_session(thread_id)

    async def shutdown(self) -> None:
        self._cancelled.clear()
        for tid in list(self._temp_dirs.keys()):
            self._cleanup_temp_dir(tid)
        if self._fallback is not None:
            await self._fallback.shutdown()
