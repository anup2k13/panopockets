"""Deterministic SandboxFakeRuntime implementing LocalAgentRuntime for offline/CI runs."""

from __future__ import annotations

import asyncio
import uuid
from collections.abc import AsyncIterator, Callable
from typing import Any

from panopockets.common.models import (
    AgentTurnEvent,
    AgentTurnRequest,
    ToolCall,
    ToolResult,
)

TurnPlanner = Callable[[AgentTurnRequest], list[AgentTurnEvent]]
ResumePlanner = Callable[[str, list[ToolResult]], list[AgentTurnEvent]]


class SandboxFakeRuntime:
    """Deterministic offline/CI LocalAgentRuntime with scripted tool calls & cancellation."""

    def __init__(
        self,
        *,
        turn_planner: TurnPlanner | None = None,
        resume_planner: ResumePlanner | None = None,
    ) -> None:
        self._turn_planner = turn_planner
        self._resume_planner = resume_planner
        self._cancelled: set[str] = set()
        self._sessions: dict[str, dict[str, Any]] = {}
        self._healthy = True

    @property
    def provider_name(self) -> str:
        return "sandbox_fake"

    async def health_check(self) -> bool:
        return self._healthy

    def _default_turn_events(self, request: AgentTurnRequest) -> list[AgentTurnEvent]:
        last_user = ""
        for msg in reversed(request.messages):
            if msg.get("role") == "user":
                last_user = str(msg.get("content", ""))
                break
        lower = last_user.lower()
        events: list[AgentTurnEvent] = []
        available = {t.name for t in request.tools}

        if ("workiq" in lower or "email" in lower or "teams" in lower) and "workiq_ask" in available:
            events.append(
                AgentTurnEvent(
                    event_type="tool_call",
                    tool_call=ToolCall(
                        call_id=f"tc-{uuid.uuid4().hex[:8]}",
                        name="workiq_ask",
                        arguments={"question": last_user[:200]},
                    ),
                )
            )
        if ("file" in lower or "brief" in lower or "workspace" in lower) and "read_workspace_file" in available:
            events.append(
                AgentTurnEvent(
                    event_type="tool_call",
                    tool_call=ToolCall(
                        call_id=f"tc-{uuid.uuid4().hex[:8]}",
                        name="read_workspace_file",
                        arguments={"relpath": "project_brief_q1.md"},
                    ),
                )
            )
        if ("approve" in lower or "mock update" in lower) and "propose_action" in available:
            events.append(
                AgentTurnEvent(
                    event_type="tool_call",
                    tool_call=ToolCall(
                        call_id=f"tc-{uuid.uuid4().hex[:8]}",
                        name="propose_action",
                        arguments={
                            "action_type": "mock_approve_workfront_item",
                            "target_resource": "APV-001",
                            "canonical_params": {"approval_id": "APV-001", "decision": "approve"},
                            "description": "Mock approval proposal for APV-001",
                        },
                    ),
                )
            )
        if ("escalat" in lower or "deepagent" in lower or "main agent" in lower) and "request_escalation" in available:
            events.append(
                AgentTurnEvent(
                    event_type="tool_call",
                    tool_call=ToolCall(
                        call_id=f"tc-{uuid.uuid4().hex[:8]}",
                        name="request_escalation",
                        arguments={
                            "goal_summary": last_user[:240],
                            "entity_ids": request.metadata.get("entity_ids", []),
                        },
                    ),
                )
            )

        if events:
            return events

        summary = (
            "Prepared your deterministic Workfront view from the local encrypted cache. "
            "All figures, dates, and status lights are authoritative daemon values."
        )
        return [
            AgentTurnEvent(event_type="text_delta", text=summary),
            AgentTurnEvent(event_type="completed", usage={"provider": "sandbox_fake", "tokens": 0}),
        ]

    async def run_turn(self, request: AgentTurnRequest) -> AsyncIterator[AgentTurnEvent]:
        self._cancelled.discard(request.thread_id)
        self._sessions[request.thread_id] = {
            "principal_id": request.principal_id,
            "session_generation": request.session_generation,
            "last_request": request,
        }
        planned = (
            self._turn_planner(request)
            if self._turn_planner is not None
            else self._default_turn_events(request)
        )
        for event in planned:
            if request.thread_id in self._cancelled:
                yield AgentTurnEvent(event_type="cancelled")
                return
            await asyncio.sleep(0)
            yield event

    async def submit_tool_results(
        self,
        thread_id: str,
        results: list[ToolResult],
    ) -> AsyncIterator[AgentTurnEvent]:
        if thread_id in self._cancelled:
            yield AgentTurnEvent(event_type="cancelled")
            return
        if self._resume_planner is not None:
            for event in self._resume_planner(thread_id, results):
                if thread_id in self._cancelled:
                    yield AgentTurnEvent(event_type="cancelled")
                    return
                await asyncio.sleep(0)
                yield event
            return
        ok_count = sum(1 for r in results if not r.is_error)
        err_count = sum(1 for r in results if r.is_error)
        yield AgentTurnEvent(
            event_type="text_delta",
            text=(
                f"Synthesized {ok_count} policy-checked tool result(s)"
                + (f" ({err_count} blocked/errored)." if err_count else ".")
            ),
        )
        yield AgentTurnEvent(
            event_type="completed",
            usage={"provider": "sandbox_fake", "tool_results": len(results)},
        )

    async def cancel_turn(self, thread_id: str) -> None:
        self._cancelled.add(thread_id)

    async def reset_session(self, thread_id: str) -> None:
        self._cancelled.discard(thread_id)
        self._sessions.pop(thread_id, None)

    async def shutdown(self) -> None:
        self._cancelled.clear()
        self._sessions.clear()
        self._healthy = False
