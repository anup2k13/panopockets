"""Option-C thin deterministic LangGraph outer state machine (Lane 1 per-thread isolation)."""

from __future__ import annotations

import asyncio
import json
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any, TypedDict

from langgraph.checkpoint.base import BaseCheckpointSaver
from langgraph.graph import END, START, StateGraph

from panopockets.common.models import (
    ActionIntent,
    AgentTurnRequest,
    DelegatedToken,
    EscalationEnvelope,
    FreshnessStatus,
    OfflineMode,
    Principal,
    ProvenanceChunk,
    TaintSource,
    TaintState,
    ToolCall,
    ToolDefinition,
    ToolResult,
    WorkfrontRecord,
)
from panopockets.daemon.agent.a2ui_workfront import (
    DEFAULT_ALLOWED_LINK_ORIGINS,
    build_workfront_dashboard_surface,
    build_workiq_context_card,
)
from panopockets.daemon.agent.action_authorizer import DaemonActionAuthorizer
from panopockets.daemon.agent.capability_broker import (
    CapabilityBroker,
    TurnProvenanceTracker,
)
from panopockets.daemon.agent.deepagent_bridge import DeepAgentEscalationBridge
from panopockets.daemon.connectors.file_broker import LocalFileBroker
from panopockets.daemon.storage.encrypted_vfs import EncryptedMemoryBackend
from panopockets.daemon.storage.ephemeral_fts import EphemeralFTSIndex
from panopockets.ports.local_agent import LocalAgentRuntime
from panopockets.ports.workiq import WorkIQProvider


class _OrchestratorState(TypedDict, total=False):
    thread_id: str
    principal_id: str
    session_generation: int
    user_message: str
    attachment_ids: list[str]
    offline_degraded: bool
    fast_path_ms: float
    narrative: str
    a2ui_surfaces: list[dict[str, Any]]
    pending_action_intent: dict[str, Any] | None
    pending_escalation_envelope: dict[str, Any] | None
    taint_state: dict[str, Any]
    tool_calls_used: int


@dataclass
class OrchestratorTurnResult:
    """Structured result emitted by GraphOrchestrator.run_turn()."""

    thread_id: str
    principal_id: str
    session_generation: int
    narrative: str
    a2ui_surfaces: list[dict[str, Any]] = field(default_factory=list)
    pending_action_intent: ActionIntent | None = None
    pending_escalation_envelope: EscalationEnvelope | None = None
    taint_state: TaintState = field(default_factory=TaintState)
    fast_path_ms: float = 0.0
    offline_degraded: bool = False
    tool_calls_used: int = 0


def default_tool_definitions() -> tuple[ToolDefinition, ...]:
    """Allowlisted tools exposed to LocalAgentRuntime (zero ambient tools)."""
    return (
        ToolDefinition(
            name="query_workfront",
            description="Search cached Workfront projects, tasks, issues, approvals, and notes.",
            parameters_schema={"type": "object", "properties": {"query": {"type": "string"}}},
        ),
        ToolDefinition(
            name="vfs_ls",
            description="List virtual files under /datasets or /memory.",
            parameters_schema={"type": "object", "properties": {"path": {"type": "string"}}},
        ),
        ToolDefinition(
            name="vfs_read",
            description="Read a virtual file under /datasets or /memory.",
            parameters_schema={"type": "object", "properties": {"path": {"type": "string"}}},
        ),
        ToolDefinition(
            name="vfs_grep",
            description="Search virtual files under /datasets or /memory.",
            parameters_schema={"type": "object", "properties": {"pattern": {"type": "string"}}},
        ),
        ToolDefinition(
            name="read_workspace_file",
            description="Read a file inside the explicit user-selected read-only workspace folder.",
            parameters_schema={"type": "object", "properties": {"relpath": {"type": "string"}}},
        ),
        ToolDefinition(
            name="read_attachment",
            description="Read a per-turn drag-and-drop attachment by attachment_id.",
            parameters_schema={
                "type": "object",
                "properties": {"attachment_id": {"type": "string"}},
            },
        ),
        ToolDefinition(
            name="workiq_fetch",
            description="Read-only OData query via Work IQ MCP policy proxy.",
            parameters_schema={
                "type": "object",
                "properties": {
                    "odata_path": {"type": "string"},
                    "select": {"type": "array", "items": {"type": "string"}},
                    "top": {"type": "integer"},
                },
            },
        ),
        ToolDefinition(
            name="workiq_ask",
            description="Read-only Microsoft 365 search question via Work IQ MCP policy proxy.",
            parameters_schema={"type": "object", "properties": {"question": {"type": "string"}}},
        ),
        ToolDefinition(
            name="select_a2ui_view",
            description="Select an approved Workfront Spectrum view layout.",
            parameters_schema={"type": "object", "properties": {"view": {"type": "string"}}},
        ),
        ToolDefinition(
            name="propose_action",
            description="Nominate a mock HITL action for daemon-authored approval card.",
            parameters_schema={
                "type": "object",
                "properties": {
                    "action_type": {"type": "string"},
                    "target_resource": {"type": "string"},
                    "canonical_params": {"type": "object"},
                    "description": {"type": "string"},
                },
            },
        ),
        ToolDefinition(
            name="request_escalation",
            description="Nominate entity IDs and goal summary for 3-point Main DeepAgent consent.",
            parameters_schema={
                "type": "object",
                "properties": {
                    "goal_summary": {"type": "string"},
                    "entity_ids": {"type": "array", "items": {"type": "string"}},
                },
            },
        ),
    )


class GraphOrchestrator:
    """Thin deterministic LangGraph shell wrapping bounded LocalAgentRuntime turns.

    - Lane 1: dedicated `asyncio.Lock` per `thread_id` so distinct threads never block each other.
    - Fast-path deterministic Workfront Spectrum A2UI paint (<500ms) from local cache.
    - All tool calls pass through `CapabilityBroker`; mutations require `ActionAuthorizer`;
      escalations ALWAYS enforce `DeepAgentEscalationBridge`'s 3-point consent gate.
    """

    def __init__(
        self,
        *,
        runtime: LocalAgentRuntime,
        broker: CapabilityBroker,
        action_authorizer: DaemonActionAuthorizer,
        escalation_bridge: DeepAgentEscalationBridge | None = None,
        workiq_provider: WorkIQProvider | None = None,
        file_broker: LocalFileBroker | None = None,
        fts: EphemeralFTSIndex | None = None,
        vfs: EncryptedMemoryBackend | None = None,
        checkpointer: BaseCheckpointSaver[str] | None = None,
        records_provider: Callable[[], Sequence[WorkfrontRecord]] | None = None,
        freshness_provider: Callable[[], FreshnessStatus | None] | None = None,
        generation_checker: Callable[[str, int], None] | None = None,
        system_instructions: str = "You are PanoPockets, an enterprise-governed assistant.",
        allowed_link_origins: Sequence[str] = DEFAULT_ALLOWED_LINK_ORIGINS,
    ) -> None:
        self._runtime = runtime
        self._broker = broker
        self._authorizer = action_authorizer
        self._escalation_bridge = escalation_bridge
        self._workiq = workiq_provider
        self._file_broker = file_broker
        self._fts = fts
        self._vfs = vfs
        self._checkpointer = checkpointer
        self._records_provider = records_provider
        self._freshness_provider = freshness_provider
        self._generation_checker = generation_checker
        self._system_instructions = system_instructions
        self._allowed_origins = tuple(allowed_link_origins)

        self._locks_guard = asyncio.Lock()
        self._thread_locks: dict[str, asyncio.Lock] = {}
        self._all_tool_defs = default_tool_definitions()
        self._tool_defs = self._compute_tool_defs()
        self._graph = self._compile_checkpoint_graph()

    def _compute_tool_defs(self) -> tuple[ToolDefinition, ...]:
        if self._workiq is None:
            return tuple(
                t for t in self._all_tool_defs if t.name not in ("workiq_fetch", "workiq_ask")
            )
        return self._all_tool_defs

    def update_configuration(
        self,
        *,
        runtime: LocalAgentRuntime | None = None,
        workiq_provider: WorkIQProvider | None = None,
        update_workiq: bool = False,
        system_instructions: str | None = None,
        allowed_link_origins: Sequence[str] | None = None,
    ) -> None:
        """Hot-update runtime, Work IQ provider, instructions, and link origins in place.

        Preserves per-thread locks so concurrent turns on the same thread remain serialized.
        """
        if runtime is not None:
            self._runtime = runtime
        if update_workiq:
            self._workiq = workiq_provider
            self._tool_defs = self._compute_tool_defs()
        if system_instructions is not None:
            self._system_instructions = system_instructions
        if allowed_link_origins is not None:
            self._allowed_origins = tuple(allowed_link_origins)

    def _compile_checkpoint_graph(self) -> Any:
        builder = StateGraph(_OrchestratorState)

        def _commit_turn(state: _OrchestratorState) -> _OrchestratorState:
            return dict(state)

        builder.add_node("commit_turn", _commit_turn)
        builder.add_edge(START, "commit_turn")
        builder.add_edge("commit_turn", END)
        return builder.compile(checkpointer=self._checkpointer)

    async def _thread_lock(self, thread_id: str) -> asyncio.Lock:
        async with self._locks_guard:
            lock = self._thread_locks.get(thread_id)
            if lock is None:
                lock = asyncio.Lock()
                self._thread_locks[thread_id] = lock
            return lock

    async def _execute_tool(
        self,
        tool_call: ToolCall,
        *,
        principal: Principal,
        session_generation: int,
        thread_id: str,
        workiq_token: DelegatedToken | None,
        tracker: TurnProvenanceTracker,
        a2ui_surfaces: list[dict[str, Any]],
        pending_holder: dict[str, Any],
    ) -> ToolResult:
        name = tool_call.name
        args = tool_call.arguments

        if name == "query_workfront":
            query = str(args.get("query", "")).strip()
            hits = self._fts.search(query, limit=15) if self._fts and query else []
            rec_index: dict[tuple[str, str], WorkfrontRecord] = {}
            if self._records_provider is not None:
                for rec in self._records_provider():
                    rec_index[(rec.dataset_id, rec.record_id)] = rec
            payload = [
                {
                    "dataset_id": h.dataset_id,
                    "record_id": h.record_id,
                    "entity_type": h.entity_type,
                    "title": h.title,
                    "status_label": h.status_label,
                }
                for h in hits
            ]
            chunks: list[ProvenanceChunk] = []
            for h in hits:
                # Notes/comments AND any record carrying tainted=True (description/comment/DE:*)
                # MUST taint the turn!
                is_comment = h.dataset_id == "workfront_notes"
                matched_rec = rec_index.get((h.dataset_id, h.record_id))
                is_tainted = is_comment or bool(matched_rec and matched_rec.tainted)
                chunks.append(
                    ProvenanceChunk(
                        chunk_id=f"wf-{h.dataset_id}-{h.record_id}",
                        source=TaintSource.WORKFRONT_COMMENT if is_comment else TaintSource.WORKFRONT_RECORD,
                        resource_id=f"{h.dataset_id}:{h.record_id}",
                        principal_id=principal.opaque_id,
                        fetched_at=datetime.now(UTC),
                        trusted=not is_tainted,
                        content=f"{h.title} ({h.status_label})",
                    )
                )
            return ToolResult(
                call_id=tool_call.call_id,
                content=json.dumps({"hits": payload}),
                provenance=tuple(chunks),
            )

        if name == "vfs_ls" and self._vfs is not None:
            entries = self._vfs.ls_info(str(args.get("path", "/")))
            return ToolResult(call_id=tool_call.call_id, content=json.dumps(entries))

        if name == "vfs_read" and self._vfs is not None:
            path = str(args.get("path", ""))
            content = self._vfs.read(path)
            is_note = "workfront_notes" in path
            record_tainted = False
            if path.endswith(".json"):
                try:
                    parsed_obj = json.loads(content)
                    if isinstance(parsed_obj, dict):
                        record_tainted = bool(parsed_obj.get("tainted", False))
                except json.JSONDecodeError:
                    record_tainted = False
            is_tainted = is_note or record_tainted
            chunk = ProvenanceChunk(
                chunk_id=f"vfs-{path}",
                source=TaintSource.WORKFRONT_COMMENT if is_note else TaintSource.WORKFRONT_RECORD,
                resource_id=path,
                principal_id=principal.opaque_id,
                fetched_at=datetime.now(UTC),
                trusted=not is_tainted,
                content=content[:4000],
            )
            return ToolResult(call_id=tool_call.call_id, content=content[:4000], provenance=(chunk,))

        if name == "vfs_grep" and self._vfs is not None:
            matches = self._vfs.grep(
                str(args.get("pattern", "")),
                path_prefix=str(args.get("path_prefix", "/")),
            )
            return ToolResult(
                call_id=tool_call.call_id,
                content=json.dumps(
                    [{"path": m.path, "line": m.line_number, "text": m.line} for m in matches]
                ),
            )

        if name == "read_workspace_file" and self._file_broker is not None:
            try:
                chunk = await self._file_broker.read_workspace_file(
                    str(args.get("relpath", "")),
                    principal_id=principal.opaque_id,
                )
                return ToolResult(
                    call_id=tool_call.call_id,
                    content=chunk.content,
                    provenance=(chunk,),
                )
            except Exception as exc:
                return ToolResult(call_id=tool_call.call_id, content=str(exc), is_error=True)

        if name == "read_attachment" and self._file_broker is not None:
            try:
                chunk = await self._file_broker.read_attachment(
                    str(args.get("attachment_id", "")),
                    principal_id=principal.opaque_id,
                    thread_id=thread_id,
                )
                return ToolResult(
                    call_id=tool_call.call_id,
                    content=chunk.content,
                    provenance=(chunk,),
                )
            except Exception as exc:
                return ToolResult(call_id=tool_call.call_id, content=str(exc), is_error=True)

        if name in ("workiq_fetch", "workiq_ask") and self._workiq is not None:
            if workiq_token is None:
                return ToolResult(
                    call_id=tool_call.call_id,
                    content="Work IQ delegated token missing; re-authentication required.",
                    is_error=True,
                )
            try:
                if name == "workiq_fetch":
                    res = await self._workiq.fetch(
                        str(args.get("odata_path", "messages")),
                        token=workiq_token,
                        select=tuple(args.get("select") or ()),
                        top=int(args.get("top", 10)),
                    )
                else:
                    res = await self._workiq.ask(
                        str(args.get("question", "")),
                        token=workiq_token,
                    )
            except Exception as exc:
                return ToolResult(call_id=tool_call.call_id, content=str(exc), is_error=True)
            if res.error_message:
                return ToolResult(
                    call_id=tool_call.call_id,
                    content=res.error_message,
                    is_error=True,
                )
            if res.provenance:
                card = build_workiq_context_card(
                    res.provenance[0],
                    item_kind="email" if name == "workiq_ask" else "sharepoint_doc",
                    title="Microsoft 365 Work IQ Context",
                    allowed_link_origins=self._allowed_origins,
                )
                a2ui_surfaces.append(
                    {
                        "surfaceId": f"workiq-{tool_call.call_id}",
                        "sendDataModel": False,
                        "origin": "daemon",
                        "components": [card],
                    }
                )
            return ToolResult(
                call_id=tool_call.call_id,
                content=json.dumps(res.data),
                provenance=res.provenance,
            )

        if name == "select_a2ui_view":
            return ToolResult(
                call_id=tool_call.call_id,
                content=f"Selected approved Workfront view: {args.get('view', 'dashboard')}",
            )

        if name == "propose_action":
            try:
                intent = await self._authorizer.propose_action(
                    principal_id=principal.opaque_id,
                    session_generation=session_generation,
                    action_type=str(args.get("action_type", "")),
                    target_resource=str(args.get("target_resource", "")),
                    canonical_params=dict(args.get("canonical_params") or {}),
                    taint_triggered=tracker.snapshot().has_tainted_input,
                    description=str(args.get("description", "")),
                )
            except Exception as exc:
                return ToolResult(call_id=tool_call.call_id, content=str(exc), is_error=True)
            pending_holder["action_intent"] = intent
            from panopockets.daemon.agent.a2ui_workfront import build_action_approval_card

            a2ui_surfaces.append(
                {
                    "surfaceId": f"action-hitl-{intent.intent_id}",
                    "sendDataModel": False,
                    "origin": "daemon",
                    "components": [build_action_approval_card(intent)],
                }
            )
            return ToolResult(
                call_id=tool_call.call_id,
                content=(
                    f"Action proposal {intent.intent_id} queued for explicit user HITL approval. "
                    "No mutation has been executed."
                ),
            )

        if name == "request_escalation" and self._escalation_bridge is not None:
            # Always route through the 3-point privacy gate — NEVER auto-escalate!
            envelope, consent_card = await self._escalation_bridge.prepare_escalation(
                principal=principal,
                session_generation=session_generation,
                thread_id=thread_id,
                goal_summary=str(args.get("goal_summary", "Escalate to Main DeepAgent")),
                chunks=tracker.chunks,
                force_tainted=tracker.snapshot().has_tainted_input,
            )
            pending_holder["escalation_envelope"] = envelope
            a2ui_surfaces.append(
                {
                    "surfaceId": f"escalation-consent-{envelope.envelope_id}",
                    "sendDataModel": False,
                    "origin": "daemon",
                    "components": [consent_card],
                }
            )
            return ToolResult(
                call_id=tool_call.call_id,
                content=(
                    f"Escalation envelope {envelope.envelope_id} prepared for mandatory 3-point "
                    "user consent preview. Zero data has been sent to Remote Main DeepAgent yet."
                ),
            )

        return ToolResult(
            call_id=tool_call.call_id,
            content=f"Tool '{name}' unavailable in current orchestrator configuration.",
            is_error=True,
        )

    async def run_turn(
        self,
        *,
        thread_id: str,
        principal: Principal,
        session_generation: int,
        user_message: str,
        attachment_ids: Sequence[str] = (),
        workiq_token: DelegatedToken | None = None,
        extra_metadata: dict[str, Any] | None = None,
        runtime_override: LocalAgentRuntime | None = None,
    ) -> OrchestratorTurnResult:
        """Execute one deterministic LangGraph-governed turn serialized per thread_id (Lane 1)."""
        lock = await self._thread_lock(thread_id)
        async with lock:
            if self._generation_checker is not None:
                self._generation_checker(principal.opaque_id, session_generation)

            active_runtime = runtime_override or self._runtime
            active_tool_defs = self._tool_defs
            active_instructions = self._system_instructions

            t0 = time.perf_counter()
            records = list(self._records_provider()) if self._records_provider else []
            freshness = self._freshness_provider() if self._freshness_provider else None
            a2ui_surfaces: list[dict[str, Any]] = []
            if records:
                a2ui_surfaces.append(
                    build_workfront_dashboard_surface(
                        records,
                        freshness=freshness,
                        allowed_link_origins=self._allowed_origins,
                    )
                )
            fast_path_ms = (time.perf_counter() - t0) * 1000.0

            tracker = TurnProvenanceTracker()
            pending_holder: dict[str, Any] = {
                "action_intent": None,
                "escalation_envelope": None,
            }

            # Honest offline read-only degrade: zero LLM tool calls, zero mutations, zero escalations.
            if self._broker.offline_mode == OfflineMode.READ_ONLY_OFFLINE:
                offline_result = OrchestratorTurnResult(
                    thread_id=thread_id,
                    principal_id=principal.opaque_id,
                    session_generation=session_generation,
                    narrative=(
                        "Offline Read-Only Mode: Control Plane bundle lease expired. Showing "
                        "cached encrypted Workfront data only (LLM tools, mutations, and escalations disabled)."
                    ),
                    a2ui_surfaces=a2ui_surfaces,
                    fast_path_ms=fast_path_ms,
                    offline_degraded=True,
                )
                await self._checkpoint_result(offline_result, user_message, list(attachment_ids))
                return offline_result

            # Ingest per-turn drag-and-drop attachments immediately (tagged untrusted).
            calls_used = 0
            if self._file_broker is not None:
                for att_id in attachment_ids:
                    att_call = ToolCall(
                        call_id=f"attach-{att_id}",
                        name="read_attachment",
                        arguments={"attachment_id": att_id},
                    )
                    res = await self._broker.authorize_and_execute(
                        att_call,
                        lambda tc: self._execute_tool(
                            tc,
                            principal=principal,
                            session_generation=session_generation,
                            thread_id=thread_id,
                            workiq_token=workiq_token,
                            tracker=tracker,
                            a2ui_surfaces=a2ui_surfaces,
                            pending_holder=pending_holder,
                        ),
                        tracker=tracker,
                        calls_used=calls_used,
                        principal_id=principal.opaque_id,
                        session_generation=session_generation,
                    )
                    calls_used += 1
                    if res.is_error:
                        # Still continue turn cleanly while recording error provenance.
                        continue

            turn_req = AgentTurnRequest(
                thread_id=thread_id,
                principal_id=principal.opaque_id,
                session_generation=session_generation,
                system_instructions=active_instructions,
                messages=({"role": "user", "content": user_message},),
                tools=active_tool_defs,
                metadata=dict(extra_metadata or {}),
            )

            narrative_parts: list[str] = []
            pending_tool_calls: list[ToolCall] = []
            async for evt in active_runtime.run_turn(turn_req):
                if evt.event_type == "text_delta":
                    narrative_parts.append(evt.text)
                elif evt.event_type == "tool_call" and evt.tool_call is not None:
                    pending_tool_calls.append(evt.tool_call)
                elif evt.event_type == "error" and evt.error:
                    narrative_parts.append(f"[Runtime error: {evt.error}]")

            if pending_tool_calls:
                tool_results: list[ToolResult] = []
                for tc in pending_tool_calls:
                    if self._generation_checker is not None:
                        self._generation_checker(principal.opaque_id, session_generation)
                    tr = await self._broker.authorize_and_execute(
                        tc,
                        lambda call: self._execute_tool(
                            call,
                            principal=principal,
                            session_generation=session_generation,
                            thread_id=thread_id,
                            workiq_token=workiq_token,
                            tracker=tracker,
                            a2ui_surfaces=a2ui_surfaces,
                            pending_holder=pending_holder,
                        ),
                        tracker=tracker,
                        calls_used=calls_used,
                        principal_id=principal.opaque_id,
                        session_generation=session_generation,
                    )
                    calls_used += 1
                    tool_results.append(tr)

                async for evt in active_runtime.submit_tool_results(thread_id, tool_results):
                    if evt.event_type == "text_delta":
                        narrative_parts.append(evt.text)
                    elif evt.event_type == "error" and evt.error:
                        narrative_parts.append(f"[Runtime error: {evt.error}]")

            if self._generation_checker is not None:
                self._generation_checker(principal.opaque_id, session_generation)

            result = OrchestratorTurnResult(
                thread_id=thread_id,
                principal_id=principal.opaque_id,
                session_generation=session_generation,
                narrative="".join(narrative_parts).strip(),
                a2ui_surfaces=a2ui_surfaces,
                pending_action_intent=pending_holder["action_intent"],
                pending_escalation_envelope=pending_holder["escalation_envelope"],
                taint_state=tracker.snapshot(),
                fast_path_ms=fast_path_ms,
                offline_degraded=False,
                tool_calls_used=calls_used,
            )
            await self._checkpoint_result(result, user_message, list(attachment_ids))
            return result

    async def _checkpoint_result(
        self,
        result: OrchestratorTurnResult,
        user_message: str,
        attachment_ids: list[str],
    ) -> None:
        state: _OrchestratorState = {
            "thread_id": result.thread_id,
            "principal_id": result.principal_id,
            "session_generation": result.session_generation,
            "user_message": user_message,
            "attachment_ids": attachment_ids,
            "offline_degraded": result.offline_degraded,
            "fast_path_ms": result.fast_path_ms,
            "narrative": result.narrative,
            "a2ui_surfaces": result.a2ui_surfaces,
            "pending_action_intent": (
                result.pending_action_intent.model_dump(mode="json")
                if result.pending_action_intent
                else None
            ),
            "pending_escalation_envelope": (
                result.pending_escalation_envelope.model_dump(mode="json")
                if result.pending_escalation_envelope
                else None
            ),
            "taint_state": result.taint_state.model_dump(mode="json"),
            "tool_calls_used": result.tool_calls_used,
        }
        await self._graph.ainvoke(
            state,
            config={"configurable": {"thread_id": result.thread_id}},
        )
