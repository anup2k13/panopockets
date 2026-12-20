"""Mock Adobe Workfront REST API server with ACL filtering and chaos endpoints."""

from __future__ import annotations

import copy
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field

from panopockets.sandbox.mock_automation_auth import MockAutomationAuthBroker
from panopockets.sandbox.synthetic_data import (
    BASE_NOW,
    PERSONA_ALEX,
    PERSONA_PRIYA,
    build_synthetic_workfront_dataset,
    deep_copy_dataset,
    generate_bulk_tasks,
)

OBJ_CODE_ALIASES: dict[str, str] = {
    "port": "port",
    "portfolio": "port",
    "prgm": "prgm",
    "program": "prgm",
    "proj": "proj",
    "project": "proj",
    "task": "task",
    "optask": "optask",
    "issue": "optask",
    "approv": "apvproc",
    "apvproc": "apvproc",
    "approval": "apvproc",
    "note": "note",
    "stat": "stat",
    "status": "stat",
}

SUPPORTED_API_VERSIONS: frozenset[str] = frozenset({"v18.0", "v19.0"})

REQUIRED_SCOPES_BY_OBJ: dict[str, tuple[str, ...]] = {
    "port": ("workfront:read:projects",),
    "prgm": ("workfront:read:projects",),
    "proj": ("workfront:read:projects",),
    "task": ("workfront:read:tasks",),
    "optask": ("workfront:read:issues",),
    "apvproc": ("workfront:read:approvals",),
    "note": ("workfront:read:notes",),
    "stat": ("workfront:read:metadata",),
}


def _parse_iso(value: str) -> datetime:
    cleaned = value.strip()
    if cleaned.endswith("Z"):
        cleaned = cleaned[:-1] + "+00:00"
    dt = datetime.fromisoformat(cleaned)
    return dt.replace(tzinfo=UTC) if dt.tzinfo is None else dt.astimezone(UTC)


def _iso_utc(dt: datetime) -> str:
    return dt.astimezone(UTC).isoformat().replace("+00:00", "Z")


def _project_fields(record: dict[str, Any], fields_param: str | None) -> dict[str, Any]:
    public = {k: v for k, v in record.items() if not k.startswith("_")}
    if not fields_param:
        return public
    requested = [f.strip() for f in fields_param.split(",") if f.strip()]
    if not requested:
        return public
    projected: dict[str, Any] = {}
    for name in requested:
        if name == "*":
            projected.update(public)
        elif name in public:
            projected[name] = public[name]
    # Always include ID when present for Workfront contract fidelity.
    if "ID" in public and "ID" not in projected:
        projected["ID"] = public["ID"]
    return projected


@dataclass
class _ChaosState:
    fail_page_enabled: bool = False
    fail_page_from_first: int = 2000
    fail_page_obj_codes: set[str] = field(default_factory=set)
    fail_page_remaining: int | None = None  # None = sticky while enabled
    rate_limit_remaining: int = 0
    retry_after_seconds: int = 5
    clock_skew_seconds: float = 0.0
    bulk_tasks_enabled: bool = False


class MockWorkfrontStore:
    """In-memory synthetic Workfront repository supporting ACLs and failure injection."""

    def __init__(self, *, now: datetime = BASE_NOW) -> None:
        self._base_now = now
        self._seed_dataset = build_synthetic_workfront_dataset(now=now)
        self.data: dict[str, list[dict[str, Any]]] = deep_copy_dataset(self._seed_dataset)
        self.revoked_access: dict[tuple[str, str], set[str]] = {}
        self.chaos = _ChaosState()
        self._note_seq = 500

    def reset(self) -> None:
        self.data = deep_copy_dataset(self._seed_dataset)
        self.revoked_access.clear()
        self.chaos = _ChaosState()

    def server_now(self) -> datetime:
        return datetime.now(UTC) + timedelta(seconds=self.chaos.clock_skew_seconds)

    def normalize_obj_code(self, raw: str) -> str:
        canonical = OBJ_CODE_ALIASES.get(raw.lower())
        if canonical is None:
            raise HTTPException(status_code=404, detail=f"Unknown Workfront objCode {raw!r}")
        return canonical

    def _find_record(self, obj_code: str, record_id: str) -> dict[str, Any] | None:
        for item in self.data.get(obj_code, []):
            if item.get("ID") == record_id:
                return item
        return None

    def _visible_records(
        self,
        obj_code: str,
        persona: str | None,
    ) -> list[dict[str, Any]]:
        rows = self.data.get(obj_code, [])
        if persona is None:
            return list(rows)
        return [r for r in rows if persona in r.get("_visible_to", [])]

    def hard_delete(self, obj_code: str, record_id: str) -> bool:
        """Scenario 1: Hard delete record silently without bumping remaining timestamps."""
        canonical = self.normalize_obj_code(obj_code)
        rows = self.data.get(canonical, [])
        for idx, rec in enumerate(rows):
            if rec.get("ID") == record_id:
                rows.pop(idx)
                return True
        return False

    def revoke_access(self, obj_code: str, record_id: str, persona: str) -> bool:
        """Scenario 2: Remove persona visibility silently without bumping lastUpdateDate."""
        canonical = self.normalize_obj_code(obj_code)
        rec = self._find_record(canonical, record_id)
        if rec is None:
            return False
        vis = list(rec.get("_visible_to", []))
        if persona in vis:
            vis.remove(persona)
            rec["_visible_to"] = vis
        self.revoked_access.setdefault((canonical, record_id), set()).add(persona)
        return True

    def apply_child_or_de_edit(
        self,
        *,
        obj_code: str,
        record_id: str,
        de_updates: dict[str, Any] | None = None,
        add_child_note_text: str | None = None,
        bump_parent_timestamp: bool = False,
    ) -> dict[str, Any]:
        """Scenario 3: Mutate custom DE: field or add child note without bumping parent lastUpdateDate."""
        canonical = self.normalize_obj_code(obj_code)
        rec = self._find_record(canonical, record_id)
        if rec is None:
            raise HTTPException(status_code=404, detail=f"Record {canonical}/{record_id} not found")

        if de_updates:
            for key, value in de_updates.items():
                if not key.startswith("DE:"):
                    raise HTTPException(status_code=400, detail=f"Expected DE:* field, got {key!r}")
                rec[key] = value

        created_note_id: str | None = None
        if add_child_note_text is not None:
            self._note_seq += 1
            created_note_id = f"NOTE-CH-{self._note_seq}"
            note_rec = {
                "ID": created_note_id,
                "objCode": "NOTE",
                "objID": record_id,
                "topNoteObjCode": canonical.upper(),
                "topObjID": record_id,
                "ownerID": rec.get("ownerID", "USR-ALEX"),
                "entryDate": _iso_utc(self.server_now()),
                "lastUpdateDate": _iso_utc(self.server_now()),
                "noteText": add_child_note_text,
                "_visible_to": list(rec.get("_visible_to", [PERSONA_ALEX])),
            }
            self.data["note"].append(note_rec)
            rec["lastNoteID"] = created_note_id

        if bump_parent_timestamp:
            rec["lastUpdateDate"] = _iso_utc(self.server_now())

        return {
            "record_id": record_id,
            "obj_code": canonical,
            "parent_last_update_date": rec.get("lastUpdateDate"),
            "de_updated": sorted((de_updates or {}).keys()),
            "created_note_id": created_note_id,
        }

    def toggle_bulk_tasks(
        self,
        *,
        enabled: bool,
        count: int = 2150,
        persona: str = PERSONA_ALEX,
    ) -> int:
        """Scenario 4a: Toggle >2,000-row task dataset."""
        base_tasks = [t for t in self.data["task"] if not str(t.get("ID", "")).startswith("TSK-BULK-")]
        if enabled:
            bulk = generate_bulk_tasks(
                count=count,
                visible_to=(persona,),
                now=self._base_now,
            )
            self.data["task"] = base_tasks + bulk
            self.chaos.bulk_tasks_enabled = True
        else:
            self.data["task"] = base_tasks
            self.chaos.bulk_tasks_enabled = False
        return len(self.data["task"])

    def inject_same_timestamp_tie(
        self,
        obj_code: str,
        timestamp_iso: str,
        count: int = 2,
        *,
        persona: str | None = None,
    ) -> list[str]:
        """Scenario 5b: Create/update records sharing identical millisecond lastUpdateDate."""
        canonical = self.normalize_obj_code(obj_code)
        rows = self._visible_records(canonical, persona)
        targets = rows[:count]
        ids: list[str] = []
        for rec in targets:
            rec["lastUpdateDate"] = timestamp_iso
            ids.append(str(rec["ID"]))
        return ids

    def should_rate_limit(self) -> int | None:
        if self.chaos.rate_limit_remaining > 0:
            self.chaos.rate_limit_remaining -= 1
            return self.chaos.retry_after_seconds
        return None

    def should_fail_page(self, obj_code: str, first: int) -> bool:
        if not self.chaos.fail_page_enabled:
            return False
        if self.chaos.fail_page_obj_codes and obj_code not in self.chaos.fail_page_obj_codes:
            return False
        if first < self.chaos.fail_page_from_first:
            return False
        if self.chaos.fail_page_remaining is not None:
            if self.chaos.fail_page_remaining <= 0:
                return False
            self.chaos.fail_page_remaining -= 1
        return True

    def chaos_summary(self) -> dict[str, Any]:
        return {
            "fail_page_enabled": self.chaos.fail_page_enabled,
            "fail_page_from_first": self.chaos.fail_page_from_first,
            "fail_page_obj_codes": sorted(self.chaos.fail_page_obj_codes),
            "fail_page_remaining": self.chaos.fail_page_remaining,
            "rate_limit_remaining": self.chaos.rate_limit_remaining,
            "retry_after_seconds": self.chaos.retry_after_seconds,
            "clock_skew_seconds": self.chaos.clock_skew_seconds,
            "bulk_tasks_enabled": self.chaos.bulk_tasks_enabled,
            "task_count": len(self.data.get("task", [])),
            "revoked_acl_count": sum(len(v) for v in self.revoked_access.values()),
        }


# ---------------------------------------------------------------------------
# Request Models for Chaos Endpoints
# ---------------------------------------------------------------------------


class _DeleteRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    obj_code: str = "task"
    record_id: str = Field(min_length=1)


class _RevokeAccessRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    obj_code: str = "task"
    record_id: str = Field(min_length=1)
    persona: str = PERSONA_ALEX


class _ChildEditRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    obj_code: str = "proj"
    record_id: str = "PRJ-001"
    de_updates: dict[str, Any] = Field(default_factory=dict)
    add_child_note_text: str | None = None
    bump_parent_timestamp: bool = False


class _BulkTasksRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    enabled: bool = True
    count: int = Field(default=2150, ge=1, le=5000)
    persona: str = PERSONA_ALEX


class _FailPageRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    enabled: bool = True
    from_first: int = Field(default=2000, ge=0)
    obj_codes: list[str] = Field(default_factory=list)
    count: int | None = Field(default=None, ge=1)


class _RateLimitRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    count: int = Field(default=2, ge=0, le=50)
    retry_after_seconds: int = Field(default=2, ge=1, le=300)


class _ClockSkewRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    offset_seconds: float = 0.0
    tie_obj_code: str | None = None
    tie_timestamp_iso: str | None = None
    tie_count: int = Field(default=2, ge=2, le=10)
    tie_persona: str | None = None


def _resolve_persona(
    request: Request,
    auth_broker: MockAutomationAuthBroker | None,
    obj_code: str,
    *,
    allow_persona_header: bool,
) -> str | None:
    auth_header = request.headers.get("authorization", "")
    if auth_broker is not None:
        if auth_header.lower().startswith("bearer "):
            token_str = auth_header[7:].strip()
            claims = auth_broker.decode_and_verify_jwt(
                token_str,
                required_scopes=REQUIRED_SCOPES_BY_OBJ.get(obj_code, ()),
                expected_audience="workfront-api",
            )
            if claims is None:
                # Distinguish revoked/forbidden vs missing scope/invalid cleanly.
                raw = auth_broker.decode_and_verify_jwt(token_str)
                if raw is not None:
                    raise HTTPException(
                        status_code=403,
                        detail=f"Delegated token missing required scope for {obj_code}",
                    )
                raise HTTPException(status_code=401, detail="Invalid, expired, or revoked token")
            persona = str(claims.get("persona", ""))
            if persona in (PERSONA_ALEX, PERSONA_PRIYA):
                return persona
            resolved = auth_broker.resolve_persona_for_identity(
                issuer=str(claims.get("iss", "")),
                tenant_id=str(claims.get("tid", "")),
                subject_oid=str(claims.get("sub", "")),
                opaque_id=str(claims.get("pp_oid", "")),
                email=str(claims.get("email", "")),
            )
            if resolved in (PERSONA_ALEX, PERSONA_PRIYA):
                return resolved
            # Fail closed: never allow unmapped JWT identities to bypass persona ACLs.
            raise HTTPException(
                status_code=403,
                detail="Authenticated token does not map to an authorized Workfront persona",
            )
        if allow_persona_header and "x-sandbox-persona" in request.headers:
            return request.headers["x-sandbox-persona"]
        raise HTTPException(status_code=401, detail="Missing Authorization: Bearer token")

    if "x-sandbox-persona" in request.headers:
        return request.headers["x-sandbox-persona"]
    return PERSONA_ALEX


def _apply_filters(
    records: list[dict[str, Any]],
    query_params: Any,
) -> list[dict[str, Any]]:
    filtered = records

    # ID_Mod=in support (used by >100-user fleet central change-detector escape hatch).
    id_mod = query_params.get("ID_Mod")
    id_val = query_params.get("ID")
    if id_mod == "in" and id_val:
        allowed_ids = {part.strip() for part in str(id_val).split(",") if part.strip()}
        filtered = [r for r in filtered if r.get("ID") in allowed_ids]
    elif id_val:
        filtered = [r for r in filtered if r.get("ID") == id_val]

    # groupID filter for dynamic status metadata queries.
    group_id = query_params.get("groupID")
    if group_id:
        filtered = [r for r in filtered if r.get("groupID") in (None, group_id)]

    # lastUpdateDate range filter.
    lud_val = query_params.get("lastUpdateDate")
    if lud_val:
        lud_mod = str(query_params.get("lastUpdateDate_Mod", "gte")).lower()
        target_dt = _parse_iso(lud_val)
        kept: list[dict[str, Any]] = []
        for rec in filtered:
            raw_ts = rec.get("lastUpdateDate")
            if not raw_ts:
                continue
            rec_dt = _parse_iso(str(raw_ts))
            if (
                (lud_mod == "gte" and rec_dt >= target_dt)
                or (lud_mod == "gt" and rec_dt > target_dt)
                or (lud_mod == "lte" and rec_dt <= target_dt)
                or (lud_mod == "lt" and rec_dt < target_dt)
                or (lud_mod == "eq" and rec_dt == target_dt)
            ):
                kept.append(rec)
        filtered = kept

    # Deterministic sorting (ID_Sort=asc|desc supported for T2 Tombstone Manifests).
    id_sort = str(query_params.get("ID_Sort", "")).lower()
    if id_sort == "desc":
        filtered = sorted(filtered, key=lambda r: str(r.get("ID", "")), reverse=True)
    else:
        filtered = sorted(filtered, key=lambda r: str(r.get("ID", "")))

    return filtered


def create_workfront_app(
    store: MockWorkfrontStore | None = None,
    *,
    auth_broker: MockAutomationAuthBroker | None = None,
    allow_persona_header: bool = False,
) -> FastAPI:
    """Create the mock Adobe Workfront REST API FastAPI application."""
    active_store = store or MockWorkfrontStore()
    app = FastAPI(title="PanoPockets Mock Workfront REST API", version="0.1.0")
    app.state.store = active_store
    app.state.auth_broker = auth_broker

    def _validate_version(api_version: str) -> None:
        if api_version not in SUPPORTED_API_VERSIONS:
            raise HTTPException(
                status_code=404,
                detail=f"Unsupported Workfront API version {api_version!r}",
            )

    def _maybe_429() -> JSONResponse | None:
        retry_after = active_store.should_rate_limit()
        if retry_after is None:
            return None
        return JSONResponse(
            status_code=429,
            content={"error": {"message": "Rate limit exceeded (chaos injection)"}},
            headers={"Retry-After": str(retry_after)},
        )

    @app.get("/health")
    async def health() -> dict[str, Any]:
        return {
            "status": "ok",
            "api_versions": sorted(SUPPORTED_API_VERSIONS),
            "counts": {k: len(v) for k, v in active_store.data.items()},
            "auth_enforced": auth_broker is not None,
        }

    @app.get("/attask/api/{api_version}/metadata/statuses")
    async def metadata_statuses(api_version: str, request: Request, response: Response) -> dict[str, Any]:
        _validate_version(api_version)
        limited = _maybe_429()
        if limited is not None:
            return limited  # type: ignore[return-value]
        persona = _resolve_persona(
            request,
            auth_broker,
            "stat",
            allow_persona_header=allow_persona_header,
        )
        rows = _apply_filters(active_store._visible_records("stat", persona), request.query_params)
        server_ts = _iso_utc(active_store.server_now())
        response.headers["X-Workfront-Server-Time"] = server_ts
        return {
            "data": [_project_fields(r, None) for r in rows],
            "meta": {"total_count": len(rows), "server_timestamp": server_ts},
        }

    @app.get("/attask/api/{api_version}/{obj_code}/count")
    async def count_objects(
        api_version: str,
        obj_code: str,
        request: Request,
        response: Response,
    ) -> dict[str, Any]:
        _validate_version(api_version)
        limited = _maybe_429()
        if limited is not None:
            return limited  # type: ignore[return-value]
        canonical = active_store.normalize_obj_code(obj_code)
        persona = _resolve_persona(
            request,
            auth_broker,
            canonical,
            allow_persona_header=allow_persona_header,
        )
        rows = _apply_filters(active_store._visible_records(canonical, persona), request.query_params)
        server_ts = _iso_utc(active_store.server_now())
        response.headers["X-Workfront-Server-Time"] = server_ts
        return {
            "data": {"count": len(rows)},
            "meta": {"server_timestamp": server_ts},
        }

    @app.get("/attask/api/{api_version}/{obj_code}/search")
    async def search_objects(
        api_version: str,
        obj_code: str,
        request: Request,
        response: Response,
    ) -> dict[str, Any]:
        _validate_version(api_version)
        limited = _maybe_429()
        if limited is not None:
            return limited  # type: ignore[return-value]
        canonical = active_store.normalize_obj_code(obj_code)
        persona = _resolve_persona(
            request,
            auth_broker,
            canonical,
            allow_persona_header=allow_persona_header,
        )

        qp = request.query_params
        try:
            first = max(0, int(qp.get("$$FIRST", "0")))
            limit = min(2000, max(1, int(qp.get("$$LIMIT", "100"))))
        except ValueError as exc:
            raise HTTPException(status_code=400, detail="Invalid $$FIRST or $$LIMIT") from exc

        if active_store.should_fail_page(canonical, first):
            return JSONResponse(  # type: ignore[return-value]
                status_code=500,
                content={
                    "error": {
                        "message": f"Injected partial page failure at $$FIRST={first} for {canonical}"
                    }
                },
            )

        fields_param = qp.get("fields")
        rows = _apply_filters(active_store._visible_records(canonical, persona), qp)
        total = len(rows)
        page_rows = rows[first : first + limit]
        has_more = (first + len(page_rows)) < total
        next_first = (first + len(page_rows)) if has_more else None
        server_ts = _iso_utc(active_store.server_now())
        response.headers["X-Workfront-Server-Time"] = server_ts
        return {
            "data": [_project_fields(r, fields_param) for r in page_rows],
            "meta": {
                "total_count": total,
                "first": first,
                "limit": limit,
                "has_more": has_more,
                "next_first": next_first,
                "server_timestamp": server_ts,
            },
        }

    @app.get("/attask/api/{api_version}/{obj_code}/{record_id}")
    async def get_object(
        api_version: str,
        obj_code: str,
        record_id: str,
        request: Request,
        response: Response,
    ) -> dict[str, Any]:
        _validate_version(api_version)
        limited = _maybe_429()
        if limited is not None:
            return limited  # type: ignore[return-value]
        canonical = active_store.normalize_obj_code(obj_code)
        persona = _resolve_persona(
            request,
            auth_broker,
            canonical,
            allow_persona_header=allow_persona_header,
        )
        rec = active_store._find_record(canonical, record_id)
        if rec is None:
            raise HTTPException(status_code=404, detail=f"{canonical}/{record_id} not found")
        if persona is not None and persona not in rec.get("_visible_to", []):
            raise HTTPException(
                status_code=403,
                detail=f"Access revoked or denied for {canonical}/{record_id}",
            )
        server_ts = _iso_utc(active_store.server_now())
        response.headers["X-Workfront-Server-Time"] = server_ts
        return {
            "data": _project_fields(rec, request.query_params.get("fields")),
            "meta": {"server_timestamp": server_ts},
        }

    # -----------------------------------------------------------------------
    # Chaos / Failure-Injection Endpoints (Scenarios 1–5)
    # -----------------------------------------------------------------------

    @app.delete("/_chaos/{obj_code}/{record_id}")
    async def chaos_delete_path(obj_code: str, record_id: str) -> dict[str, Any]:
        deleted = active_store.hard_delete(obj_code, record_id)
        if not deleted:
            raise HTTPException(status_code=404, detail=f"{obj_code}/{record_id} not found")
        return {"status": "deleted", "obj_code": obj_code, "record_id": record_id}

    @app.post("/_chaos/delete")
    async def chaos_delete(req: _DeleteRequest) -> dict[str, Any]:
        deleted = active_store.hard_delete(req.obj_code, req.record_id)
        if not deleted:
            raise HTTPException(status_code=404, detail=f"{req.obj_code}/{req.record_id} not found")
        return {"status": "deleted", "obj_code": req.obj_code, "record_id": req.record_id}

    @app.post("/_chaos/revoke-access")
    async def chaos_revoke_access(req: _RevokeAccessRequest) -> dict[str, Any]:
        ok = active_store.revoke_access(req.obj_code, req.record_id, req.persona)
        if not ok:
            raise HTTPException(status_code=404, detail=f"{req.obj_code}/{req.record_id} not found")
        return {
            "status": "access_revoked",
            "obj_code": req.obj_code,
            "record_id": req.record_id,
            "persona": req.persona,
        }

    @app.post("/_chaos/child-edit")
    async def chaos_child_edit(req: _ChildEditRequest) -> dict[str, Any]:
        return active_store.apply_child_or_de_edit(
            obj_code=req.obj_code,
            record_id=req.record_id,
            de_updates=req.de_updates,
            add_child_note_text=req.add_child_note_text,
            bump_parent_timestamp=req.bump_parent_timestamp,
        )

    @app.post("/_chaos/bulk-tasks")
    async def chaos_bulk_tasks(req: _BulkTasksRequest) -> dict[str, Any]:
        total_tasks = active_store.toggle_bulk_tasks(
            enabled=req.enabled,
            count=req.count,
            persona=req.persona,
        )
        return {
            "status": "bulk_tasks_updated",
            "enabled": req.enabled,
            "total_tasks": total_tasks,
        }

    @app.post("/_chaos/fail-page")
    async def chaos_fail_page(req: _FailPageRequest) -> dict[str, Any]:
        active_store.chaos.fail_page_enabled = req.enabled
        active_store.chaos.fail_page_from_first = req.from_first
        active_store.chaos.fail_page_obj_codes = {
            active_store.normalize_obj_code(c) for c in req.obj_codes
        }
        active_store.chaos.fail_page_remaining = req.count
        return {"status": "chaos_applied", "state": active_store.chaos_summary()}

    @app.post("/_chaos/rate-limit")
    async def chaos_rate_limit(req: _RateLimitRequest) -> dict[str, Any]:
        active_store.chaos.rate_limit_remaining = req.count
        active_store.chaos.retry_after_seconds = req.retry_after_seconds
        return {"status": "chaos_applied", "state": active_store.chaos_summary()}

    @app.post("/_chaos/clock-skew")
    async def chaos_clock_skew(req: _ClockSkewRequest) -> dict[str, Any]:
        active_store.chaos.clock_skew_seconds = req.offset_seconds
        tied_ids: list[str] = []
        if req.tie_obj_code and req.tie_timestamp_iso:
            tied_ids = active_store.inject_same_timestamp_tie(
                req.tie_obj_code,
                req.tie_timestamp_iso,
                count=req.tie_count,
                persona=req.tie_persona,
            )
        return {
            "status": "chaos_applied",
            "tied_ids": tied_ids,
            "server_now": _iso_utc(active_store.server_now()),
            "state": active_store.chaos_summary(),
        }

    @app.post("/_chaos/reset")
    async def chaos_reset() -> dict[str, Any]:
        active_store.reset()
        return {"status": "reset", "state": active_store.chaos_summary()}

    @app.get("/_chaos/state")
    async def chaos_state() -> dict[str, Any]:
        return active_store.chaos_summary()

    @app.get("/_chaos/snapshot/{obj_code}")
    async def chaos_snapshot(obj_code: str) -> dict[str, Any]:
        canonical = active_store.normalize_obj_code(obj_code)
        return {"count": len(active_store.data[canonical]), "items": copy.deepcopy(active_store.data[canonical])}

    return app
