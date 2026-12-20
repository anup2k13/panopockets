"""Option-A Legal Fallback: CorporateGatewayRuntime (1-line policy.yaml switch)."""

from __future__ import annotations

import json
import uuid
from collections.abc import AsyncIterator
from typing import Any
from urllib.parse import urlparse

import httpx

from panopockets.common.models import (
    AgentTurnEvent,
    AgentTurnRequest,
    ToolCall,
    ToolResult,
)
from panopockets.common.tls import inject_corporate_tls


class CorporateGatewayRuntime:
    """LocalAgentRuntime calling an approved corporate OpenAI-compatible LLM gateway.

    Activated via a single policy.yaml switch (`local_runtime.provider: corporate_gateway`)
    if Enterprise Legal restricts M365/Workfront context from flowing to GitHub Copilot.
    """

    def __init__(
        self,
        *,
        endpoint_url: str,
        model: str = "corp-default",
        api_key: str | None = None,
        allowed_hosts: tuple[str, ...] = (),
        transport: httpx.AsyncBaseTransport | None = None,
        timeout_seconds: float = 60.0,
    ) -> None:
        inject_corporate_tls()
        parsed = urlparse(endpoint_url)
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            raise ValueError(f"Invalid corporate gateway URL: {endpoint_url!r}")
        if allowed_hosts and parsed.hostname.lower() not in {h.lower() for h in allowed_hosts}:
            raise PermissionError(
                f"Corporate gateway host {parsed.hostname!r} not in signed allowlist"
            )
        self._endpoint_url = endpoint_url.rstrip("/")
        self._model = model
        self._api_key = api_key
        self._client = httpx.AsyncClient(
            transport=transport,
            timeout=timeout_seconds,
            trust_env=True,
        )
        self._cancelled: set[str] = set()
        self._histories: dict[str, list[dict[str, Any]]] = {}

    @property
    def provider_name(self) -> str:
        return "corporate_gateway"

    def _headers(self) -> dict[str, str]:
        headers = {"Content-Type": "application/json"}
        if self._api_key:
            headers["Authorization"] = f"Bearer {self._api_key}"
        return headers

    async def health_check(self) -> bool:
        try:
            resp = await self._client.get(
                f"{self._endpoint_url}/health",
                headers=self._headers(),
                timeout=5.0,
            )
            return resp.status_code == 200
        except Exception:
            return False

    def _format_tools(self, request: AgentTurnRequest) -> list[dict[str, Any]]:
        return [
            {
                "type": "function",
                "function": {
                    "name": t.name,
                    "description": t.description,
                    "parameters": t.parameters_schema,
                },
            }
            for t in request.tools
        ]

    async def _call_gateway(
        self,
        thread_id: str,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None = None,
    ) -> AsyncIterator[AgentTurnEvent]:
        if thread_id in self._cancelled:
            yield AgentTurnEvent(event_type="cancelled")
            return
        body: dict[str, Any] = {"model": self._model, "messages": messages}
        if tools:
            body["tools"] = tools
        try:
            resp = await self._client.post(
                f"{self._endpoint_url}/v1/chat/completions",
                headers=self._headers(),
                json=body,
            )
            resp.raise_for_status()
            data = resp.json()
        except Exception as exc:
            yield AgentTurnEvent(event_type="error", error=f"Corporate gateway call failed: {exc}")
            return

        if thread_id in self._cancelled:
            yield AgentTurnEvent(event_type="cancelled")
            return

        choices = data.get("choices") or []
        if not choices:
            yield AgentTurnEvent(event_type="error", error="Corporate gateway returned empty choices")
            return
        msg = choices[0].get("message") or {}
        messages.append(msg)
        content = msg.get("content")
        if content:
            yield AgentTurnEvent(event_type="text_delta", text=str(content))

        for raw_tc in msg.get("tool_calls") or []:
            fn = raw_tc.get("function") or {}
            raw_args = fn.get("arguments", "{}")
            try:
                args = json.loads(raw_args) if isinstance(raw_args, str) else dict(raw_args)
            except json.JSONDecodeError:
                args = {}
            yield AgentTurnEvent(
                event_type="tool_call",
                tool_call=ToolCall(
                    call_id=str(raw_tc.get("id") or f"tc-{uuid.uuid4().hex[:8]}"),
                    name=str(fn.get("name", "")),
                    arguments=args,
                ),
            )
        if not (msg.get("tool_calls") or []):
            yield AgentTurnEvent(event_type="completed", usage=dict(data.get("usage") or {}))

    async def run_turn(self, request: AgentTurnRequest) -> AsyncIterator[AgentTurnEvent]:
        self._cancelled.discard(request.thread_id)
        messages: list[dict[str, Any]] = [
            {"role": "system", "content": request.system_instructions},
            *[dict(m) for m in request.messages],
        ]
        self._histories[request.thread_id] = messages
        async for evt in self._call_gateway(
            request.thread_id,
            messages,
            tools=self._format_tools(request),
        ):
            yield evt

    async def submit_tool_results(
        self,
        thread_id: str,
        results: list[ToolResult],
    ) -> AsyncIterator[AgentTurnEvent]:
        messages = self._histories.setdefault(thread_id, [])
        for r in results:
            messages.append(
                {
                    "role": "tool",
                    "tool_call_id": r.call_id,
                    "content": r.content,
                }
            )
        async for evt in self._call_gateway(thread_id, messages):
            yield evt

    async def cancel_turn(self, thread_id: str) -> None:
        self._cancelled.add(thread_id)

    async def reset_session(self, thread_id: str) -> None:
        self._cancelled.discard(thread_id)
        self._histories.pop(thread_id, None)

    async def shutdown(self) -> None:
        self._cancelled.clear()
        self._histories.clear()
        await self._client.aclose()
