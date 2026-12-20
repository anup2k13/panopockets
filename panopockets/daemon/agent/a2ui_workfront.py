"""Deterministic (<5ms) Adobe Workfront Spectrum & governance A2UI surface builders.

Matches docs/A2UI_WORKFRONT_CATALOG.md exactly:
- 100% of business facts come strictly from authoritative local Python state.
- All 12 catalog components supported.
- Enforces `sendDataModel: false`, zero arbitrary remote Image URLs, strict https
  link origin allowlist, and hard component depth/count caps.
- Remote A2UI payloads can NEVER forge daemon-authored `ActionApprovalCard` or
  `EscalationConsentCard` surfaces.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterable, Sequence
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlparse

from panopockets.common.models import (
    ActionIntent,
    ConditionLevel,
    DatasetDiff,
    EscalationEnvelope,
    EscalationEvent,
    FreshnessStatus,
    ProvenanceChunk,
    WorkfrontEntityType,
    WorkfrontRecord,
    WorkfrontStatusMeta,
)

MAX_COMPONENT_DEPTH = 12
MAX_COMPONENT_COUNT = 250
DEFAULT_ALLOWED_LINK_ORIGINS: tuple[str, ...] = (
    "https://workfront.acme-synth.example",
    "https://sharepoint.acme-synth.example",
    "http://127.0.0.1",
)

CATALOG_COMPONENT_TYPES: frozenset[str] = frozenset(
    {
        "WorkfrontSummaryBar",
        "WorkfrontProjectCard",
        "WorkfrontWorkList",
        "WorkfrontTimeline",
        "WorkfrontApprovalCard",
        "StatusBadge",
        "ConditionLight",
        "ActionApprovalCard",
        "EscalationConsentCard",
        "DeepAgentTraceCard",
        "DatasetDiffCard",
        "WorkIQContextCard",
    }
)

DAEMON_ONLY_COMPONENTS: frozenset[str] = frozenset(
    {"ActionApprovalCard", "EscalationConsentCard"}
)

_IMAGE_URL_KEY_RE = re.compile(r"(?i)(image|avatar|icon|img|src|thumbnail).*url$")
_BLOCKED_IMAGE_KEYS: frozenset[str] = frozenset(
    {
        "src",
        "image",
        "imageurl",
        "image_url",
        "avatarurl",
        "avatar_url",
        "iconurl",
        "icon_url",
        "backgroundimage",
        "background_image",
        "poster",
    }
)


class A2UISecurityError(ValueError):
    """Raised when an A2UI surface violates security sandbox rules."""


def _iso_utc(dt: datetime | None) -> str | None:
    if dt is None:
        return None
    val = dt.replace(tzinfo=UTC) if dt.tzinfo is None else dt.astimezone(UTC)
    return val.isoformat().replace("+00:00", "Z")


def _owner_initials(name: str | None) -> str:
    if not name:
        return "??"
    parts = [p for p in name.strip().split() if p]
    if len(parts) == 1:
        return parts[0][:2].upper()
    return (parts[0][0] + parts[-1][0]).upper()


def _sanitize_url(
    url: str | None,
    allowed_origins: Iterable[str],
) -> str | None:
    """Allow only origins explicitly on the signed bundle allowlist (neutralize others)."""
    if not url:
        return None
    parsed = urlparse(url.strip())
    if parsed.scheme not in ("https", "http") or not parsed.hostname:
        return None
    if parsed.username or parsed.password:
        return None
    origin = f"{parsed.scheme}://{parsed.hostname}".lower()
    allowed_set = {o.rstrip("/").lower() for o in allowed_origins}
    # Require https for non-loopback hosts.
    if parsed.scheme == "http" and parsed.hostname not in ("127.0.0.1", "localhost"):
        return None
    if origin in allowed_set:
        return url.strip()
    return None


def _freshness_meta(freshness: FreshnessStatus | None) -> dict[str, Any]:
    if freshness is None:
        return {
            "lastVerifiedSyncAt": None,
            "upstreamFreshness": "Unknown",
            "isStale": True,
        }
    if freshness.rate_limited_until is not None:
        state = "Throttled (429)"
    elif freshness.last_error:
        state = "Delayed"
    elif freshness.is_stale:
        state = "Offline Read-Only"
    else:
        state = "Live (< 90s)"
    return {
        "lastVerifiedSyncAt": _iso_utc(freshness.last_verified_sync_at),
        "upstreamFreshness": state,
        "upstreamFreshnessAt": _iso_utc(freshness.upstream_freshness_at),
        "isStale": freshness.is_stale,
    }


def _variance_days(
    planned: datetime | None,
    projected: datetime | None,
) -> int | None:
    if planned is None or projected is None:
        return None
    p1 = planned.replace(tzinfo=UTC) if planned.tzinfo is None else planned.astimezone(UTC)
    p2 = projected.replace(tzinfo=UTC) if projected.tzinfo is None else projected.astimezone(UTC)
    return int(round((p2 - p1).total_seconds() / 86400.0))


def _priority_label(priority: int | None) -> str:
    if priority is None:
        return "Normal"
    if priority >= 4:
        return "Urgent"
    if priority == 3:
        return "High"
    if priority == 2:
        return "Normal"
    return "Low"


def _status_color_token(meta: WorkfrontStatusMeta | None) -> str:
    if meta is None:
        return "gray"
    raw = meta.color_token.lower()
    mapping = {
        "blue": "blue",
        "info": "blue",
        "green": "green",
        "positive": "green",
        "amber": "amber",
        "notice": "amber",
        "warning": "amber",
        "red": "red",
        "negative": "red",
        "purple": "purple",
        "gray": "gray",
        "neutral": "gray",
    }
    return mapping.get(raw, "gray")


# ---------------------------------------------------------------------------
# Atomic Spectrum Primitives (Components 6 & 7)
# ---------------------------------------------------------------------------


def build_condition_light(condition: ConditionLevel | str) -> dict[str, Any]:
    """Never color-only: always returns colorToken + distinct icon shape + explicit text label."""
    val = condition.value if isinstance(condition, ConditionLevel) else str(condition).lower()
    if val in ("on_target", "on"):
        return {
            "component": "ConditionLight",
            "sendDataModel": False,
            "props": {
                "condition": "on_target",
                "colorToken": "green",
                "icon": "check-circle",
                "label": "On Target",
            },
        }
    if val in ("at_risk", "ar"):
        return {
            "component": "ConditionLight",
            "sendDataModel": False,
            "props": {
                "condition": "at_risk",
                "colorToken": "amber",
                "icon": "warning-triangle",
                "label": "At Risk",
            },
        }
    if val in ("in_trouble", "it"):
        return {
            "component": "ConditionLight",
            "sendDataModel": False,
            "props": {
                "condition": "in_trouble",
                "colorToken": "red",
                "icon": "alert-octagon",
                "label": "In Trouble",
            },
        }
    return {
        "component": "ConditionLight",
        "sendDataModel": False,
        "props": {
            "condition": "unknown",
            "colorToken": "gray",
            "icon": "circle-dash",
            "label": "Unknown",
        },
    }


def build_status_badge(
    status_code: str,
    status_meta: WorkfrontStatusMeta | None = None,
) -> dict[str, Any]:
    """Dynamic org/group custom Workfront status pill (no hardcoded code maps)."""
    label = status_meta.label if status_meta else status_code
    equates = status_meta.equates_with if status_meta else status_code
    color = _status_color_token(status_meta)
    return {
        "component": "StatusBadge",
        "sendDataModel": False,
        "props": {
            "code": status_code,
            "label": label,
            "equatesWith": equates,
            "colorToken": color,
        },
    }


# ---------------------------------------------------------------------------
# Workfront Spectrum Surface Builders (Components 1 – 5)
# ---------------------------------------------------------------------------


def build_summary_bar(
    *,
    projects: Sequence[WorkfrontRecord],
    tasks: Sequence[WorkfrontRecord],
    approvals: Sequence[WorkfrontRecord],
    freshness: FreshnessStatus | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    ref = now or datetime.now(UTC)
    active_tasks = [
        t
        for t in tasks
        if not (t.status_meta and t.status_meta.equates_with.upper() in ("CPL", "DED"))
        and t.status.upper() not in ("CPL", "DED")
    ]
    overdue_tasks = [
        t
        for t in active_tasks
        if t.planned_completion_date is not None
        and (
            t.planned_completion_date.replace(tzinfo=UTC)
            if t.planned_completion_date.tzinfo is None
            else t.planned_completion_date.astimezone(UTC)
        )
        < ref
    ]
    risk_projects = [
        p
        for p in projects
        if p.condition in (ConditionLevel.AT_RISK, ConditionLevel.IN_TROUBLE)
    ]
    pending_approvals = [
        a
        for a in approvals
        if a.status.upper() in ("PND", "PENDING", "AWF")
        or (a.status_meta and a.status_meta.equates_with.upper() in ("PND", "PENDING"))
    ]
    planned_hours = round(sum(float(r.planned_hours or 0.0) for r in (*projects, *tasks)), 1)
    actual_hours = round(sum(float(r.actual_hours or 0.0) for r in (*projects, *tasks)), 1)
    return {
        "component": "WorkfrontSummaryBar",
        "sendDataModel": False,
        "props": {
            "activeTasksCount": len(active_tasks),
            "overdueTasksCount": len(overdue_tasks),
            "atRiskOrTroubleProjectsCount": len(risk_projects),
            "pendingApprovalsCount": len(pending_approvals),
            "plannedHoursTotal": planned_hours,
            "actualHoursTotal": actual_hours,
            "freshness": _freshness_meta(freshness),
        },
    }


def build_project_card(
    project: WorkfrontRecord,
    *,
    freshness: FreshnessStatus | None = None,
    allowed_link_origins: Iterable[str] = DEFAULT_ALLOWED_LINK_ORIGINS,
    workfront_base_url: str = "https://workfront.acme-synth.example",
) -> dict[str, Any]:
    raw_url = f"{workfront_base_url.rstrip('/')}/project/{project.record_id}/overview"
    safe_url = _sanitize_url(raw_url, allowed_link_origins)
    return {
        "component": "WorkfrontProjectCard",
        "sendDataModel": False,
        "props": {
            "projectId": project.record_id,
            "referenceNumber": project.ref_number or project.record_id,
            "name": project.name,
            "portfolioName": project.raw_projected.get("portfolioName") or project.portfolio_id,
            "programName": project.raw_projected.get("programName") or project.program_id,
            "ownerName": project.owner_name or "Unassigned",
            "ownerInitials": _owner_initials(project.owner_name),
            "condition": build_condition_light(project.condition)["props"],
            "status": build_status_badge(project.status, project.status_meta)["props"],
            "percentComplete": max(0.0, min(100.0, float(project.percent_complete or 0.0))),
            "plannedCompletionDate": _iso_utc(project.planned_completion_date),
            "projectedCompletionDate": _iso_utc(project.projected_completion_date),
            "varianceDays": _variance_days(
                project.planned_completion_date, project.projected_completion_date
            ),
            "plannedHours": project.planned_hours,
            "actualHours": project.actual_hours,
            "workfrontUrl": safe_url,
            "freshness": _freshness_meta(freshness),
        },
    }


def build_work_list(
    *,
    title: str,
    entity_kind: str,
    items: Sequence[WorkfrontRecord],
    freshness: FreshnessStatus | None = None,
    allowed_link_origins: Iterable[str] = DEFAULT_ALLOWED_LINK_ORIGINS,
    workfront_base_url: str = "https://workfront.acme-synth.example",
) -> dict[str, Any]:
    rows: list[dict[str, Any]] = []
    for item in items[:200]:
        raw_url = f"{workfront_base_url.rstrip('/')}/{item.entity_type.value}/{item.record_id}"
        rows.append(
            {
                "id": item.record_id,
                "entityType": item.entity_type.value,
                "referenceNumber": item.ref_number or item.record_id,
                "name": item.name,
                "parentName": item.project_id or item.parent_id,
                "condition": build_condition_light(item.condition)["props"],
                "status": build_status_badge(item.status, item.status_meta)["props"],
                "priority": _priority_label(item.priority),
                "dueDate": _iso_utc(item.planned_completion_date),
                "varianceDays": _variance_days(
                    item.planned_completion_date, item.projected_completion_date
                ),
                "assigneeName": (
                    item.assignee_names[0] if item.assignee_names else (item.owner_name or "Unassigned")
                ),
                "percentComplete": item.percent_complete,
                "workfrontUrl": _sanitize_url(raw_url, allowed_link_origins),
            }
        )
    return {
        "component": "WorkfrontWorkList",
        "sendDataModel": False,
        "props": {
            "title": title,
            "entityKind": entity_kind if entity_kind in ("project", "task", "issue", "mixed") else "mixed",
            "rows": rows,
            "freshness": _freshness_meta(freshness),
        },
    }


def build_timeline(
    *,
    title: str,
    items: Sequence[WorkfrontRecord],
    freshness: FreshnessStatus | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    ref = now or datetime.now(UTC)
    dated = [
        r for r in items if r.planned_start_date is not None and r.planned_completion_date is not None
    ]
    bars: list[dict[str, Any]] = []
    all_dates: list[datetime] = [ref]
    for rec in dated[:50]:
        assert rec.planned_start_date is not None and rec.planned_completion_date is not None
        p_start = rec.planned_start_date
        p_end = rec.planned_completion_date
        proj_end = rec.projected_completion_date
        all_dates.extend([p_start, p_end])
        if proj_end is not None:
            all_dates.append(proj_end)
        end_utc = p_end.replace(tzinfo=UTC) if p_end.tzinfo is None else p_end.astimezone(UTC)
        is_overdue = end_utc < ref and (rec.percent_complete or 0.0) < 100.0
        bars.append(
            {
                "id": rec.record_id,
                "label": rec.name,
                "plannedStart": _iso_utc(p_start),
                "plannedEnd": _iso_utc(p_end),
                "projectedStart": _iso_utc(p_start) if proj_end else None,
                "projectedEnd": _iso_utc(proj_end),
                "condition": build_condition_light(rec.condition)["props"],
                "percentComplete": max(0.0, min(100.0, float(rec.percent_complete or 0.0))),
                "isOverdue": is_overdue,
            }
        )
    win_start = min(all_dates)
    win_end = max(all_dates)
    return {
        "component": "WorkfrontTimeline",
        "sendDataModel": False,
        "props": {
            "title": title,
            "windowStart": _iso_utc(win_start),
            "windowEnd": _iso_utc(win_end),
            "todayIso": _iso_utc(ref),
            "bars": bars,
            "freshness": _freshness_meta(freshness),
        },
    }


def build_approval_card(
    approval: WorkfrontRecord,
    *,
    freshness: FreshnessStatus | None = None,
    allowed_link_origins: Iterable[str] = DEFAULT_ALLOWED_LINK_ORIGINS,
    workfront_base_url: str = "https://workfront.acme-synth.example",
    now: datetime | None = None,
) -> dict[str, Any]:
    ref = now or datetime.now(UTC)
    deadline = approval.planned_completion_date
    is_overdue = False
    if deadline is not None:
        dl = deadline.replace(tzinfo=UTC) if deadline.tzinfo is None else deadline.astimezone(UTC)
        is_overdue = dl < ref
    target_code = str(approval.raw_projected.get("objCode") or "TASK").upper()
    target_id = str(approval.raw_projected.get("objID") or approval.parent_id or approval.record_id)
    raw_url = f"{workfront_base_url.rstrip('/')}/approval/{approval.record_id}"
    return {
        "component": "WorkfrontApprovalCard",
        "sendDataModel": False,
        "props": {
            "approvalId": approval.record_id,
            "targetObjectCode": target_code,
            "targetId": target_id,
            "targetName": approval.name,
            "approverRole": str(approval.raw_projected.get("roleID") or "Approver"),
            "requesterName": str(approval.raw_projected.get("requesterID") or approval.owner_name or "Requester"),
            "decisionDeadline": _iso_utc(deadline),
            "isOverdue": is_overdue,
            "status": build_status_badge(approval.status, approval.status_meta)["props"],
            "summaryNote": str(approval.raw_projected.get("comment") or "")[:500] or None,
            "summaryNoteUntrusted": bool(approval.raw_projected.get("comment")),
            "workfrontUrl": _sanitize_url(raw_url, allowed_link_origins),
            "readOnlyV1": True,
            "freshness": _freshness_meta(freshness),
        },
    }


# ---------------------------------------------------------------------------
# Governance / HITL / Escalation / Sync / Work IQ Builders (Components 8 – 12)
# ---------------------------------------------------------------------------


def build_action_approval_card(intent: ActionIntent) -> dict[str, Any]:
    """Daemon-authored trusted HITL approval card built strictly from immutable ActionIntent."""
    return {
        "component": "ActionApprovalCard",
        "sendDataModel": False,
        "authoredBy": "daemon",
        "props": {
            "intentId": intent.intent_id,
            "nonce": intent.csprng_nonce,
            "principalId": intent.principal_id,
            "actionType": intent.action_type,
            "targetLabel": intent.target_resource,
            "targetRevision": intent.target_revision or "unknown",
            "canonicalParams": dict(intent.canonical_params),
            "paramsSha256": intent.params_sha256,
            "expiresAt": _iso_utc(intent.expires_at),
            "isMockAction": intent.action_type.startswith("mock_"),
            "taintTriggered": intent.taint_triggered,
        },
    }


def build_escalation_consent_card(
    envelope: EscalationEnvelope,
    *,
    blocked_by_dlp: bool = False,
) -> dict[str, Any]:
    """Daemon-authored trusted 3-point preview card built strictly from EscalationEnvelope."""
    preview_json = json.dumps(
        {
            "destination": envelope.destination,
            "goal_summary": envelope.goal_summary,
            "sources": [s.model_dump(mode="json") for s in envelope.sources],
            "redacted_excerpts": list(envelope.redacted_excerpts),
        },
        sort_keys=True,
        indent=2,
        ensure_ascii=False,
    )
    return {
        "component": "EscalationConsentCard",
        "sendDataModel": False,
        "authoredBy": "daemon",
        "props": {
            "envelopeId": envelope.envelope_id,
            "nonce": envelope.csprng_nonce,
            "destination": envelope.destination,
            "sources": [
                {
                    "sourceType": s.source.value.upper(),
                    "label": s.label,
                    "idOrFilename": s.resource_id,
                    "classification": s.classification.value.capitalize(),
                    "tainted": not s.trusted,
                }
                for s in envelope.sources
            ],
            "byteCount": envelope.payload_bytes,
            "maxBytes": 16384,
            "payloadSha256": envelope.payload_sha256,
            "redactionsApplied": envelope.redaction_count,
            "taintedTurn": envelope.has_tainted_input,
            "blockedByDlp": blocked_by_dlp,
            "redactedPreviewJson": preview_json,
            "expiresAt": _iso_utc(envelope.expires_at),
        },
    }


def build_deepagent_trace_card(
    *,
    run_id: str,
    thread_id: str,
    status: str,
    events: Sequence[EscalationEvent] = (),
    last_event_id: str | None = None,
    reconnect_attempt: int = 0,
    allowed_link_origins: Iterable[str] = DEFAULT_ALLOWED_LINK_ORIGINS,
) -> dict[str, Any]:
    steps: list[dict[str, Any]] = []
    citations: list[dict[str, Any]] = []
    for evt in events:
        if evt.event_type in ("run_started", "subagent_step", "run_completed", "run_cancelled"):
            steps.append(
                {
                    "stepId": evt.event_id,
                    "label": str(
                        evt.payload.get("summary")
                        or evt.payload.get("step")
                        or evt.event_type.replace("_", " ").title()
                    ),
                    "state": (
                        "done"
                        if evt.event_type in ("run_completed", "subagent_step")
                        else ("error" if evt.event_type == "run_cancelled" else "active")
                    ),
                    "timestampUtc": _iso_utc(evt.timestamp),
                }
            )
        elif evt.event_type == "evidence_cited":
            for cit in evt.payload.get("citations") or []:
                if isinstance(cit, dict):
                    safe_url = _sanitize_url(cit.get("url"), allowed_link_origins)
                    citations.append({"label": str(cit.get("label", "Source")), "url": safe_url})
                else:
                    citations.append({"label": str(cit)})
    return {
        "component": "DeepAgentTraceCard",
        "sendDataModel": False,
        "props": {
            "runId": run_id,
            "threadId": thread_id,
            "status": status,
            "lastEventId": last_event_id or (events[-1].event_id if events else None),
            "steps": steps,
            "evidenceCitations": citations,
            "reconnectAttempt": reconnect_attempt,
        },
    }


def build_dataset_diff_card(
    *,
    dataset_id: str,
    diffs: Sequence[DatasetDiff],
    freshness: FreshnessStatus | None = None,
) -> dict[str, Any]:
    tier_map = {
        "t1_hot": "T1",
        "t2_tombstone": "T2",
        "t3_sibling": "T3",
        "daily_reconcile": "RECONCILE",
    }
    return {
        "component": "DatasetDiffCard",
        "sendDataModel": False,
        "props": {
            "datasetId": dataset_id,
            "freshness": _freshness_meta(freshness),
            "changes": [
                {
                    "diffId": d.diff_id,
                    "changeType": d.operation.value.upper(),
                    "entityType": d.entity_type.value,
                    "entityId": d.record_id,
                    "summary": d.summary or f"{d.operation.value}: {', '.join(d.changed_fields)}",
                    "detectedAt": _iso_utc(d.detected_at),
                    "tier": tier_map.get(d.sync_tier.value, "T1"),
                }
                for d in diffs[:100]
            ],
        },
    }


def build_workiq_context_card(
    chunk: ProvenanceChunk,
    *,
    item_kind: str = "email",
    title: str = "Microsoft 365 Context",
    sender_or_author: str | None = None,
    source_url: str | None = None,
    allowed_link_origins: Iterable[str] = DEFAULT_ALLOWED_LINK_ORIGINS,
) -> dict[str, Any]:
    """Always marks M365 context as untrusted external content with plain-text excerpt."""
    safe_kind = (
        item_kind
        if item_kind in ("email", "calendar_event", "teams_message", "sharepoint_doc")
        else "email"
    )
    return {
        "component": "WorkIQContextCard",
        "sendDataModel": False,
        "props": {
            "itemKind": safe_kind,
            "title": title,
            "excerpt": chunk.content[:1500],
            "senderOrAuthor": sender_or_author,
            "timestampUtc": _iso_utc(chunk.fetched_at),
            "provenanceSource": "M365_WORKIQ",
            "trusted": False,
            "sourceUrl": _sanitize_url(source_url, allowed_link_origins),
        },
    }


def build_workfront_dashboard_surface(
    records: Sequence[WorkfrontRecord],
    *,
    freshness: FreshnessStatus | None = None,
    allowed_link_origins: Iterable[str] = DEFAULT_ALLOWED_LINK_ORIGINS,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Assemble a validated multi-component Workfront Spectrum A2UI surface (<5ms)."""
    projects = [r for r in records if r.entity_type == WorkfrontEntityType.PROJECT]
    tasks = [r for r in records if r.entity_type == WorkfrontEntityType.TASK]
    issues = [r for r in records if r.entity_type == WorkfrontEntityType.ISSUE]
    approvals = [r for r in records if r.entity_type == WorkfrontEntityType.APPROVAL]

    components: list[dict[str, Any]] = [
        build_summary_bar(
            projects=projects,
            tasks=tasks,
            approvals=approvals,
            freshness=freshness,
            now=now,
        )
    ]
    for proj in projects[:6]:
        components.append(
            build_project_card(
                proj,
                freshness=freshness,
                allowed_link_origins=allowed_link_origins,
            )
        )
    if tasks or issues:
        components.append(
            build_work_list(
                title="My Work (Tasks & Issues)",
                entity_kind="mixed" if (tasks and issues) else ("task" if tasks else "issue"),
                items=[*tasks, *issues],
                freshness=freshness,
                allowed_link_origins=allowed_link_origins,
            )
        )
    if projects or tasks:
        components.append(
            build_timeline(
                title="Planned vs. Projected Timeline",
                items=[*projects, *tasks],
                freshness=freshness,
                now=now,
            )
        )
    for apv in approvals[:5]:
        components.append(
            build_approval_card(
                apv,
                freshness=freshness,
                allowed_link_origins=allowed_link_origins,
                now=now,
            )
        )

    surface = {
        "surfaceId": "workfront-dashboard",
        "sendDataModel": False,
        "origin": "daemon",
        "components": components,
    }
    return validate_a2ui_surface(surface, allowed_link_origins=allowed_link_origins)


# ---------------------------------------------------------------------------
# Strict Surface Validator (Enforced on Both Local & Remote A2UI Payloads)
# ---------------------------------------------------------------------------


def _walk_check(
    node: Any,
    *,
    depth: int,
    allowed_origins: set[str],
    counter: list[int],
) -> Any:
    if depth > MAX_COMPONENT_DEPTH:
        raise A2UISecurityError(f"A2UI payload exceeded max depth {MAX_COMPONENT_DEPTH}")
    if isinstance(node, dict):
        counter[0] += 1
        if counter[0] > MAX_COMPONENT_COUNT * 40:
            raise A2UISecurityError("A2UI payload exceeded max structural node budget")
        cleaned: dict[str, Any] = {}
        for k, v in node.items():
            key_lower = str(k).lower()
            if k == "sendDataModel" and v is True:
                raise A2UISecurityError("sendDataModel=true is forbidden by default")
            if (_IMAGE_URL_KEY_RE.match(str(k)) or key_lower in _BLOCKED_IMAGE_KEYS) and v:
                raise A2UISecurityError(f"Remote Image URL field {k!r} is strictly blocked")
            if key_lower == "image" and isinstance(v, dict) and v.get("url"):
                raise A2UISecurityError("Remote Image URLs are strictly blocked")
            if str(k) in ("workfrontUrl", "sourceUrl", "url") and isinstance(v, str):
                cleaned[k] = _sanitize_url(v, allowed_origins)
            else:
                cleaned[k] = _walk_check(
                    v,
                    depth=depth + 1,
                    allowed_origins=allowed_origins,
                    counter=counter,
                )
        return cleaned
    if isinstance(node, list):
        return [
            _walk_check(item, depth=depth + 1, allowed_origins=allowed_origins, counter=counter)
            for item in node
        ]
    if isinstance(node, str) and node.strip().lower().startswith("data:image/"):
        raise A2UISecurityError("Embedded data:image/ URI is strictly blocked")
    return node


def validate_a2ui_surface(
    surface: dict[str, Any],
    *,
    allowed_link_origins: Iterable[str] = DEFAULT_ALLOWED_LINK_ORIGINS,
    is_remote: bool = False,
) -> dict[str, Any]:
    """Validate an A2UI surface against catalog allowlist, depth/count caps, and URL/Image guards."""
    if surface.get("sendDataModel") is True:
        raise A2UISecurityError("Surface-level sendDataModel=true is forbidden")
    components = surface.get("components")
    if not isinstance(components, list):
        raise A2UISecurityError("A2UI surface must contain a 'components' list")
    if len(components) > MAX_COMPONENT_COUNT:
        raise A2UISecurityError(
            f"A2UI surface has {len(components)} components (max {MAX_COMPONENT_COUNT})"
        )

    allowed_origins = {o.rstrip("/").lower() for o in allowed_link_origins}
    effective_origin = "remote" if is_remote else str(surface.get("origin") or "unknown")
    sanitized_components: list[dict[str, Any]] = []
    counter = [0]
    for comp in components:
        if not isinstance(comp, dict):
            raise A2UISecurityError("Each A2UI component must be a mapping object")
        comp_type = comp.get("component")
        if comp_type not in CATALOG_COMPONENT_TYPES:
            raise A2UISecurityError(f"Unknown or unapproved A2UI component: {comp_type!r}")
        if effective_origin != "daemon" and comp_type in DAEMON_ONLY_COMPONENTS:
            raise A2UISecurityError(
                f"Non-daemon surface ({effective_origin!r}) forbidden from rendering "
                f"daemon-only card {comp_type!r}"
            )
        sanitized_components.append(
            _walk_check(comp, depth=1, allowed_origins=allowed_origins, counter=counter)
        )

    return {
        "surfaceId": str(surface.get("surfaceId") or "surface"),
        "sendDataModel": False,
        "origin": effective_origin,
        "components": sanitized_components,
    }
