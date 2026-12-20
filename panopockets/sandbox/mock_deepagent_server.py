"""Mock Remote Main LangGraph DeepAgent Server with resumable SSE streams and chaos."""

from __future__ import annotations

import asyncio
import json
import secrets
from collections.abc import AsyncIterator
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.responses import JSONResponse, StreamingResponse
from pydantic import BaseModel, ConfigDict, Field

REQUIRED_ATTRIBUTION_FIELDS: tuple[str, ...] = (
    "issuer",
    "tenant_id",
    "subject_oid",
    "payload_sha256",
    "envelope_id",
)

FORBIDDEN_FORWARDED_HEADERS: tuple[str, ...] = (
    "x-copilot-token",
    "x-github-token",
    "x-workiq-token",
)


def _iso_now() -> str:
    return datetime.now(UTC).isoformat().replace("+00:00", "Z")


@dataclass
class _RunState:
    run_id: str
    thread_id: str
    envelope_id: str
    goal_summary: str
    attribution_claim: dict[str, Any]
    status: str = "running"
    execution_count: int = 1
    cancelled: bool = False
    events: list[dict[str, Any]] = field(default_factory=list)
    created_at: str = field(default_factory=_iso_now)


@dataclass
class _DeepAgentChaos:
    disconnect_after_seq: int | None = None
    disconnect_sticky: bool = False
    delay_seconds: float = 0.0
    force_500_remaining: int = 0


class MockDeepAgentStore:
    """In-memory mock LangGraph Agent Server with deterministic idempotent event logs."""

    def __init__(self) -> None:
        self.threads: dict[str, dict[str, Any]] = {}
        self.runs: dict[str, _RunState] = {}
        self.chaos = _DeepAgentChaos()

    def reset_chaos(self) -> None:
        self.chaos = _DeepAgentChaos()

    def create_thread(self, metadata: dict[str, Any] | None = None) -> dict[str, Any]:
        thread_id = f"thr-{secrets.token_hex(6)}"
        record = {
            "thread_id": thread_id,
            "metadata": dict(metadata or {}),
            "created_at": _iso_now(),
        }
        self.threads[thread_id] = record
        return record

    def create_run(
        self,
        thread_id: str,
        *,
        envelope: dict[str, Any],
        attribution_claim: dict[str, Any],
    ) -> _RunState:
        if thread_id not in self.threads:
            raise HTTPException(status_code=404, detail=f"Thread {thread_id!r} not found")
        run_id = f"run-{secrets.token_hex(6)}"
        goal = str(envelope.get("goal_summary", "Cross-system analysis"))
        env_id = str(envelope.get("envelope_id", "env-unknown"))
        sources = envelope.get("sources", [])
        source_labels = [str(s.get("label") or s.get("resource_id", "source")) for s in sources]

        # Pre-generate deterministic event log so reconnects replay without duplicate execution.
        now_ts = _iso_now()
        events = [
            {
                "seq": 1,
                "event_id": f"{run_id}:1",
                "run_id": run_id,
                "thread_id": thread_id,
                "event_type": "run_started",
                "timestamp": now_ts,
                "payload": {
                    "envelope_id": env_id,
                    "goal_summary": goal,
                    "execution_count": 1,
                },
            },
            {
                "seq": 2,
                "event_id": f"{run_id}:2",
                "run_id": run_id,
                "thread_id": thread_id,
                "event_type": "subagent_step",
                "timestamp": now_ts,
                "payload": {
                    "step": "evidence_triage",
                    "status": "completed",
                    "summary": f"Validated {len(source_labels)} redacted source reference(s).",
                },
            },
            {
                "seq": 3,
                "event_id": f"{run_id}:3",
                "run_id": run_id,
                "thread_id": thread_id,
                "event_type": "evidence_cited",
                "timestamp": now_ts,
                "payload": {
                    "citations": source_labels or ["workfront_summary"],
                },
            },
            {
                "seq": 4,
                "event_id": f"{run_id}:4",
                "run_id": run_id,
                "thread_id": thread_id,
                "event_type": "answer_delta",
                "timestamp": now_ts,
                "payload": {
                    "text": (
                        f"[Main DeepAgent Synthesis] Completed analysis for '{goal}'. "
                        "Primary risk driver identified from cited synthetic records; "
                        "no corporate mutations were executed."
                    ),
                },
            },
            {
                "seq": 5,
                "event_id": f"{run_id}:5",
                "run_id": run_id,
                "thread_id": thread_id,
                "event_type": "run_completed",
                "timestamp": now_ts,
                "payload": {
                    "status": "completed",
                    "execution_count": 1,
                },
            },
        ]
        run = _RunState(
            run_id=run_id,
            thread_id=thread_id,
            envelope_id=env_id,
            goal_summary=goal,
            attribution_claim=dict(attribution_claim),
            status="running",
            execution_count=1,
            events=events,
        )
        self.runs[run_id] = run
        return run

    def get_run(self, thread_id: str, run_id: str) -> _RunState:
        run = self.runs.get(run_id)
        if run is None or run.thread_id != thread_id:
            raise HTTPException(status_code=404, detail=f"Run {run_id!r} not found in thread {thread_id!r}")
        return run

    def cancel_run(self, thread_id: str, run_id: str) -> _RunState:
        run = self.get_run(thread_id, run_id)
        run.cancelled = True
        run.status = "cancelled"
        return run


def _parse_last_event_seq(last_event_id: str | None) -> int:
    if not last_event_id:
        return 0
    raw = last_event_id.strip()
    if ":" in raw:
        raw = raw.rsplit(":", 1)[1]
    try:
        return max(0, int(raw))
    except ValueError:
        return 0


class _CreateThreadRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    metadata: dict[str, Any] = Field(default_factory=dict)


class _CreateRunRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    envelope: dict[str, Any]
    attribution_claim: dict[str, Any]


class _DisconnectChaosRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    disconnect_after_seq: int | None = Field(default=2, ge=1, le=5)
    sticky: bool = False


class _TimeoutChaosRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    delay_seconds: float = Field(default=1.0, ge=0.0, le=30.0)


class _Force500Request(BaseModel):
    model_config = ConfigDict(extra="forbid")
    count: int = Field(default=1, ge=0, le=20)


def create_deepagent_app(
    store: MockDeepAgentStore | None = None,
    *,
    require_attribution: bool = True,
) -> FastAPI:
    """Create the mock Remote Main LangGraph DeepAgent FastAPI server."""
    active_store = store or MockDeepAgentStore()
    app = FastAPI(title="PanoPockets Mock Main DeepAgent", version="0.1.0")
    app.state.store = active_store

    def _reject_forwarded_local_tokens(request: Request) -> None:
        for hdr in FORBIDDEN_FORWARDED_HEADERS:
            if request.headers.get(hdr):
                raise HTTPException(
                    status_code=400,
                    detail=f"Forbidden forwarded credential header {hdr!r} (dual-auth split violated)",
                )
        auth = request.headers.get("authorization", "")
        if "ghp_" in auth or "github_pat_" in auth:
            raise HTTPException(
                status_code=400,
                detail="Forbidden Copilot/GitHub token forwarded to Main DeepAgent",
            )

    @app.get("/health")
    async def health() -> dict[str, Any]:
        return {
            "status": "ok",
            "threads": len(active_store.threads),
            "runs": len(active_store.runs),
            "require_attribution": require_attribution,
        }

    @app.post("/threads")
    async def create_thread(req: _CreateThreadRequest, request: Request) -> dict[str, Any]:
        _reject_forwarded_local_tokens(request)
        return active_store.create_thread(req.metadata)

    @app.post("/threads/{thread_id}/runs")
    async def create_run(
        thread_id: str,
        req: _CreateRunRequest,
        request: Request,
    ) -> dict[str, Any]:
        _reject_forwarded_local_tokens(request)
        if active_store.chaos.force_500_remaining > 0:
            active_store.chaos.force_500_remaining -= 1
            return JSONResponse(  # type: ignore[return-value]
                status_code=500,
                content={"error": {"message": "Injected Main DeepAgent 500 error"}},
            )
        if require_attribution:
            missing = [f for f in REQUIRED_ATTRIBUTION_FIELDS if not req.attribution_claim.get(f)]
            if missing:
                raise HTTPException(
                    status_code=400,
                    detail=f"Missing required caller-attribution fields: {missing}",
                )
        run = active_store.create_run(
            thread_id,
            envelope=req.envelope,
            attribution_claim=req.attribution_claim,
        )
        return {
            "run_id": run.run_id,
            "thread_id": run.thread_id,
            "envelope_id": run.envelope_id,
            "status": run.status,
            "execution_count": run.execution_count,
            "created_at": run.created_at,
        }

    @app.get("/threads/{thread_id}/runs/{run_id}")
    async def get_run_status(thread_id: str, run_id: str) -> dict[str, Any]:
        run = active_store.get_run(thread_id, run_id)
        return {
            "run_id": run.run_id,
            "thread_id": run.thread_id,
            "envelope_id": run.envelope_id,
            "status": run.status,
            "cancelled": run.cancelled,
            "execution_count": run.execution_count,
            "event_count": len(run.events),
            "attribution_claim": run.attribution_claim,
        }

    @app.post("/threads/{thread_id}/runs/{run_id}/cancel")
    async def cancel_run(thread_id: str, run_id: str) -> dict[str, Any]:
        run = active_store.cancel_run(thread_id, run_id)
        return {
            "run_id": run.run_id,
            "thread_id": run.thread_id,
            "status": run.status,
            "cancelled": True,
        }

    @app.get("/threads/{thread_id}/runs/{run_id}/stream")
    async def stream_run(
        thread_id: str,
        run_id: str,
        request: Request,
        last_event_id: str | None = Header(default=None, alias="Last-Event-ID"),
    ) -> StreamingResponse:
        _reject_forwarded_local_tokens(request)
        run = active_store.get_run(thread_id, run_id)
        cursor_hdr = last_event_id or request.query_params.get("last_event_id")
        after_seq = _parse_last_event_seq(cursor_hdr)

        async def _event_gen() -> AsyncIterator[bytes]:
            if active_store.chaos.delay_seconds > 0:
                await asyncio.sleep(active_store.chaos.delay_seconds)

            disconnect_at = active_store.chaos.disconnect_after_seq
            if disconnect_at is not None and not active_store.chaos.disconnect_sticky:
                # Consume one-shot disconnect trigger so the reconnect finishes cleanly.
                active_store.chaos.disconnect_after_seq = None

            if run.cancelled:
                cancel_evt = {
                    "seq": max(after_seq + 1, 99),
                    "event_id": f"{run.run_id}:cancelled",
                    "run_id": run.run_id,
                    "thread_id": run.thread_id,
                    "event_type": "run_cancelled",
                    "timestamp": _iso_now(),
                    "payload": {"status": "cancelled"},
                }
                yield (
                    f"id: {cancel_evt['event_id']}\n"
                    f"event: run_cancelled\n"
                    f"data: {json.dumps(cancel_evt)}\n\n"
                ).encode()
                return

            for evt in run.events:
                if evt["seq"] <= after_seq:
                    continue
                if run.cancelled:
                    return
                frame = (
                    f"id: {evt['event_id']}\n"
                    f"event: {evt['event_type']}\n"
                    f"data: {json.dumps(evt)}\n\n"
                )
                yield frame.encode()
                if disconnect_at is not None and evt["seq"] == disconnect_at:
                    # Simulate abrupt mid-stream disconnect (client resumes via Last-Event-ID).
                    return

            if not run.cancelled:
                run.status = "completed"

        return StreamingResponse(
            _event_gen(),
            media_type="text/event-stream",
            headers={
                "Cache-Control": "no-cache",
                "Connection": "keep-alive",
                "X-Accel-Buffering": "no",
            },
        )

    @app.post("/_chaos/disconnect")
    async def chaos_disconnect(req: _DisconnectChaosRequest) -> dict[str, Any]:
        active_store.chaos.disconnect_after_seq = req.disconnect_after_seq
        active_store.chaos.disconnect_sticky = req.sticky
        return {
            "status": "chaos_applied",
            "disconnect_after_seq": req.disconnect_after_seq,
            "sticky": req.sticky,
        }

    @app.post("/_chaos/timeout")
    async def chaos_timeout(req: _TimeoutChaosRequest) -> dict[str, Any]:
        active_store.chaos.delay_seconds = req.delay_seconds
        return {"status": "chaos_applied", "delay_seconds": req.delay_seconds}

    @app.post("/_chaos/force-500")
    async def chaos_force_500(req: _Force500Request) -> dict[str, Any]:
        active_store.chaos.force_500_remaining = req.count
        return {"status": "chaos_applied", "force_500_remaining": req.count}

    @app.post("/_chaos/reset")
    async def chaos_reset() -> dict[str, Any]:
        active_store.reset_chaos()
        return {"status": "reset"}

    @app.get("/_chaos/state")
    async def chaos_state() -> dict[str, Any]:
        return {
            "disconnect_after_seq": active_store.chaos.disconnect_after_seq,
            "disconnect_sticky": active_store.chaos.disconnect_sticky,
            "delay_seconds": active_store.chaos.delay_seconds,
            "force_500_remaining": active_store.chaos.force_500_remaining,
        }

    return app
