"""Dynamic Workfront status metadata adapter, entity normalizer, and projected content hashing."""

from __future__ import annotations

import re
import time
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from typing import Any

from panopockets.common.crypto import canonical_json_bytes, sha256_hex
from panopockets.common.models import (
    ConditionLevel,
    DelegatedToken,
    SkillManifest,
    WorkfrontEntityType,
    WorkfrontRecord,
    WorkfrontStatusMeta,
)
from panopockets.ports.dataset_sync import DatasetSyncProvider

COMPLETE_EQUATES_WITH: frozenset[str] = frozenset({"CPL", "CLS", "RLV", "DED"})
DECIDED_APPROVAL_EQUATES: frozenset[str] = frozenset({"APR", "REJ", "DEC", "CPL", "CLS", "DED"})

_WF_COLON_MS_RE = re.compile(
    r"^(?P<base>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}):(?P<ms>\d{3})(?P<tz>Z|[+-]\d{4}|[+-]\d{2}:\d{2})?$"
)
_COMPACT_TZ_RE = re.compile(r"([+-]\d{2})(\d{2})$")

DEFAULT_STATUS_DEFINITIONS: tuple[WorkfrontStatusMeta, ...] = (
    WorkfrontStatusMeta(code="NEW", label="New", equates_with="NEW", color_token="info"),
    WorkfrontStatusMeta(code="CUR", label="Current", equates_with="CUR", color_token="positive"),
    WorkfrontStatusMeta(code="INP", label="In Progress", equates_with="INP", color_token="info"),
    WorkfrontStatusMeta(code="ONH", label="On Hold", equates_with="ONH", color_token="warning"),
    WorkfrontStatusMeta(code="PLN", label="Planning", equates_with="PLN", color_token="neutral"),
    WorkfrontStatusMeta(code="CPL", label="Complete", equates_with="CPL", color_token="positive"),
    WorkfrontStatusMeta(code="DED", label="Dead", equates_with="DED", color_token="neutral"),
    WorkfrontStatusMeta(code="OPN", label="Open", equates_with="OPN", color_token="info"),
    WorkfrontStatusMeta(code="RLV", label="Resolved", equates_with="RLV", color_token="positive"),
    WorkfrontStatusMeta(code="CLS", label="Closed", equates_with="CLS", color_token="positive"),
    WorkfrontStatusMeta(code="PND", label="Pending", equates_with="PND", color_token="warning"),
    WorkfrontStatusMeta(code="APR", label="Approved", equates_with="APR", color_token="positive"),
    WorkfrontStatusMeta(code="REJ", label="Rejected", equates_with="REJ", color_token="negative"),
    WorkfrontStatusMeta(code="DEC", label="Decision Made", equates_with="DEC", color_token="neutral"),
)

_GLOBAL_GROUP_KEY = "__global__"


def parse_workfront_datetime(value: Any) -> datetime | None:
    """Parse Workfront or ISO-8601 timestamps into UTC-aware datetime objects."""
    if value is None or value == "":
        return None
    if isinstance(value, datetime):
        return value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)
    if isinstance(value, (int, float)):
        # Treat large numbers as epoch milliseconds.
        seconds = value / 1000.0 if abs(value) > 10_000_000_000 else float(value)
        return datetime.fromtimestamp(seconds, tz=UTC)
    if not isinstance(value, str):
        return None

    text = value.strip()
    if not text:
        return None

    # Handle Adobe Workfront legacy format: 2026-12-20T10:15:30:123-0500
    wf_match = _WF_COLON_MS_RE.match(text)
    if wf_match:
        tz_part = wf_match.group("tz") or "+00:00"
        if tz_part == "Z":
            tz_part = "+00:00"
        elif len(tz_part) == 5 and ":" not in tz_part:
            tz_part = f"{tz_part[:3]}:{tz_part[3:]}"
        text = f"{wf_match.group('base')}.{wf_match.group('ms')}{tz_part}"
    else:
        if text.endswith("Z"):
            text = f"{text[:-1]}+00:00"
        tz_match = _COMPACT_TZ_RE.search(text)
        if tz_match and not text.endswith(f"{tz_match.group(1)}:{tz_match.group(2)}"):
            text = _COMPACT_TZ_RE.sub(r"\1:\2", text)

    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    return parsed.replace(tzinfo=UTC) if parsed.tzinfo is None else parsed.astimezone(UTC)


def normalize_condition(value: Any) -> ConditionLevel:
    """Normalize Workfront condition codes/labels into ConditionLevel."""
    if value is None:
        return ConditionLevel.UNKNOWN
    if isinstance(value, ConditionLevel):
        return value
    raw = str(value).strip().upper().replace(" ", "_").replace("-", "_")
    if raw in {"ON", "ON_TARGET", "ONTARGET", "GREEN", "OK"}:
        return ConditionLevel.ON_TARGET
    if raw in {"AR", "AT_RISK", "ATRISK", "YELLOW", "AMBER", "WARNING"}:
        return ConditionLevel.AT_RISK
    if raw in {"IT", "IN_TROUBLE", "INTROUBLE", "RED", "CRITICAL"}:
        return ConditionLevel.IN_TROUBLE
    return ConditionLevel.UNKNOWN


class WorkfrontMetadataAdapter:
    """Caches and resolves dynamic org/group custom Workfront status metadata."""

    def __init__(
        self,
        *,
        default_ttl_seconds: float = 3600.0,
        seed_defaults: bool = True,
    ) -> None:
        self._ttl_seconds = default_ttl_seconds
        self._cache: dict[str, dict[str, WorkfrontStatusMeta]] = {}
        self._fetched_at: dict[str, float] = {}
        if seed_defaults:
            self._cache[_GLOBAL_GROUP_KEY] = {
                item.code.upper(): item for item in DEFAULT_STATUS_DEFINITIONS
            }

    def update_cache(
        self,
        statuses: Sequence[WorkfrontStatusMeta],
        *,
        group_id: str | None = None,
    ) -> None:
        """Install fetched tenant/group status metadata into cache."""
        bucket_key = group_id or _GLOBAL_GROUP_KEY
        bucket = dict(self._cache.get(bucket_key, {}))
        for meta in statuses:
            target_bucket_key = meta.group_id or bucket_key
            if target_bucket_key != bucket_key:
                target_bucket = dict(self._cache.get(target_bucket_key, {}))
                target_bucket[meta.code.upper()] = meta
                self._cache[target_bucket_key] = target_bucket
                self._fetched_at[target_bucket_key] = time.monotonic()
            else:
                bucket[meta.code.upper()] = meta
        self._cache[bucket_key] = bucket
        self._fetched_at[bucket_key] = time.monotonic()

    def is_fresh(self, *, group_id: str | None = None) -> bool:
        bucket_key = group_id or _GLOBAL_GROUP_KEY
        fetched = self._fetched_at.get(bucket_key)
        if fetched is None:
            return False
        return (time.monotonic() - fetched) < self._ttl_seconds

    async def refresh(
        self,
        provider: DatasetSyncProvider,
        token: DelegatedToken,
        *,
        group_id: str | None = None,
        force: bool = False,
    ) -> list[WorkfrontStatusMeta]:
        """Fetch dynamic status metadata from provider if missing/stale/forced."""
        if not force and self.is_fresh(group_id=group_id):
            bucket_key = group_id or _GLOBAL_GROUP_KEY
            return list(self._cache.get(bucket_key, {}).values())
        statuses = await provider.fetch_status_metadata(token, group_id=group_id)
        self.update_cache(statuses, group_id=group_id)
        return statuses

    def resolve_status(
        self,
        code: str,
        *,
        group_id: str | None = None,
    ) -> WorkfrontStatusMeta:
        """Resolve a status code via group cache -> global cache -> neutral fallback."""
        normalized = (code or "UNKNOWN").strip().upper()
        if group_id and group_id in self._cache:
            group_hit = self._cache[group_id].get(normalized)
            if group_hit is not None:
                return group_hit
        global_hit = self._cache.get(_GLOBAL_GROUP_KEY, {}).get(normalized)
        if global_hit is not None:
            return global_hit
        return WorkfrontStatusMeta(
            code=normalized,
            label=normalized.title(),
            equates_with="UNKNOWN",
            color_token="neutral",
            group_id=group_id,
        )

    def is_complete_status(self, code: str, *, group_id: str | None = None) -> bool:
        """Return True if the resolved status equates to a complete/terminal task or issue state."""
        meta = self.resolve_status(code, group_id=group_id)
        return meta.equates_with.upper() in COMPLETE_EQUATES_WITH

    def is_pending_approval_status(self, code: str, *, group_id: str | None = None) -> bool:
        """Return True if an approval status is still awaiting decision."""
        meta = self.resolve_status(code, group_id=group_id)
        return meta.equates_with.upper() not in DECIDED_APPROVAL_EQUATES


def _extract_raw_field(raw: Mapping[str, Any], field_name: str) -> Any:
    """Resolve top-level, nested parameterValues DE: field, or child-reference fields."""
    if field_name in raw:
        val = raw[field_name]
        if field_name == "assignments:ID" and isinstance(val, list):
            return sorted(
                str(item["ID"] if isinstance(item, Mapping) and "ID" in item else item)
                for item in val
            )
        return val

    if field_name.startswith("DE:"):
        param_values = raw.get("parameterValues")
        if isinstance(param_values, Mapping):
            bare_key = field_name[3:]
            if field_name in param_values:
                return param_values[field_name]
            if bare_key in param_values:
                return param_values[bare_key]
        return None

    if field_name == "assignments:ID":
        assignments = raw.get("assignments")
        if isinstance(assignments, list):
            ids: list[str] = []
            for item in assignments:
                if isinstance(item, Mapping) and item.get("ID") is not None:
                    ids.append(str(item["ID"]))
                elif item is not None:
                    ids.append(str(item))
            return sorted(ids)
        return None

    return None


def _normalize_for_hash(value: Any) -> Any:
    """Normalize lists/dicts/timestamps so non-semantic formatting never alters hashes."""
    if isinstance(value, datetime):
        return value.replace(tzinfo=UTC).isoformat().replace("+00:00", "Z") if value.tzinfo is None else value.astimezone(UTC).isoformat().replace("+00:00", "Z")
    if isinstance(value, Mapping):
        return {str(k): _normalize_for_hash(v) for k, v in sorted(value.items(), key=lambda kv: str(kv[0]))}
    if isinstance(value, (list, tuple)):
        return [_normalize_for_hash(item) for item in value]
    return value


def extract_projected_fields(
    raw: Mapping[str, Any],
    skill: SkillManifest,
) -> dict[str, Any]:
    """Extract deterministic projected field map used for content hashing and diffs."""
    keys: list[str] = list(skill.projected_hash_fields)
    for de_key in skill.custom_de_fields:
        if de_key not in keys:
            keys.append(de_key)

    projected: dict[str, Any] = {}
    for key in sorted(keys):
        projected[key] = _normalize_for_hash(_extract_raw_field(raw, key))
    return projected


def compute_projected_hash(raw: Mapping[str, Any], skill: SkillManifest) -> str:
    """Compute SHA-256 over canonical JSON of projected_hash_fields (+ custom DE: fields)."""
    projected = extract_projected_fields(raw, skill)
    return sha256_hex(canonical_json_bytes(projected))


def diff_projected_fields(
    previous_raw: Mapping[str, Any] | None,
    current_raw: Mapping[str, Any],
) -> tuple[str, ...]:
    """Return sorted field names whose canonical representation changed."""
    if previous_raw is None:
        return tuple(sorted(current_raw.keys()))
    all_keys = sorted(set(previous_raw.keys()) | set(current_raw.keys()))
    changed: list[str] = []
    for key in all_keys:
        if canonical_json_bytes(previous_raw.get(key)) != canonical_json_bytes(current_raw.get(key)):
            changed.append(key)
    return tuple(changed)


def _extract_custom_de_fields(raw: Mapping[str, Any], skill: SkillManifest) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in raw.items():
        if key.startswith("DE:"):
            result[key] = _normalize_for_hash(value)
    param_values = raw.get("parameterValues")
    if isinstance(param_values, Mapping):
        for key, value in param_values.items():
            de_key = key if str(key).startswith("DE:") else f"DE:{key}"
            result.setdefault(de_key, _normalize_for_hash(value))
    for de_key in skill.custom_de_fields:
        if de_key not in result:
            extracted = _extract_raw_field(raw, de_key)
            if extracted is not None:
                result[de_key] = _normalize_for_hash(extracted)
    return result


def _extract_assignees(raw: Mapping[str, Any]) -> tuple[str, ...]:
    names: list[str] = []
    if isinstance(raw.get("assigneeNames"), (list, tuple)):
        names.extend(str(item) for item in raw["assigneeNames"] if item)
    elif isinstance(raw.get("assignments"), list):
        for item in raw["assignments"]:
            if isinstance(item, Mapping):
                label = item.get("assignedToName") or item.get("name") or item.get("ID")
                if label:
                    names.append(str(label))
            elif item:
                names.append(str(item))
    elif raw.get("assignedToName"):
        names.append(str(raw["assignedToName"]))
    elif raw.get("assignedToID"):
        names.append(str(raw["assignedToID"]))
    elif raw.get("approverName"):
        names.append(str(raw["approverName"]))
    elif raw.get("approverID"):
        names.append(str(raw["approverID"]))
    return tuple(sorted(set(names)))


def _extract_owner_name(raw: Mapping[str, Any]) -> str | None:
    if raw.get("ownerName"):
        return str(raw["ownerName"])
    owner = raw.get("owner")
    if isinstance(owner, Mapping) and owner.get("name"):
        return str(owner["name"])
    if raw.get("requesterName"):
        return str(raw["requesterName"])
    if raw.get("ownerID"):
        return str(raw["ownerID"])
    if raw.get("requesterID"):
        return str(raw["requesterID"])
    return None


def _to_float_or_none(value: Any) -> float | None:
    if value is None or value == "":
        return None
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def _to_int_or_none(value: Any) -> int | None:
    if value is None or value == "":
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def normalize_workfront_record(
    raw: Mapping[str, Any],
    skill: SkillManifest,
    *,
    principal_id: str,
    metadata: WorkfrontMetadataAdapter | None = None,
    group_id: str | None = None,
) -> WorkfrontRecord:
    """Normalize a raw Workfront REST payload into a typed WorkfrontRecord."""
    record_id = str(raw.get("ID") or raw.get("id") or "").strip()
    if not record_id:
        raise ValueError(f"Workfront record in {skill.dataset_id!r} missing required ID field")

    last_update = (
        parse_workfront_datetime(raw.get("lastUpdateDate"))
        or parse_workfront_datetime(raw.get("entryDate"))
        or datetime.fromtimestamp(0, tz=UTC)
    )

    if skill.entity_type == WorkfrontEntityType.NOTE:
        note_text = str(raw.get("noteText") or "").strip()
        name = note_text[:80] if note_text else f"Note {record_id}"
        status_code = str(raw.get("status") or "NOTE").upper()
    else:
        name = str(raw.get("name") or raw.get("title") or record_id)
        status_code = str(raw.get("status") or "UNKNOWN").upper()

    resolved_group = group_id or (str(raw["groupID"]) if raw.get("groupID") else None)
    status_meta = (
        metadata.resolve_status(status_code, group_id=resolved_group)
        if metadata is not None
        else None
    )

    pct = _to_float_or_none(raw.get("percentComplete"))
    if pct is not None:
        pct = max(0.0, min(100.0, pct))

    planned_completion = parse_workfront_datetime(
        raw.get("plannedCompletionDate") or raw.get("decisionDeadline")
    )
    projected_completion = parse_workfront_datetime(raw.get("projectedCompletionDate"))

    projected = extract_projected_fields(raw, skill)
    projected_hash = sha256_hex(canonical_json_bytes(projected))

    # Preserve non-projected tainted text values on raw_projected only if declared on skill.
    for extra_field in skill.fields:
        if extra_field not in projected and extra_field in raw:
            projected[extra_field] = _normalize_for_hash(_extract_raw_field(raw, extra_field))

    tainted = skill.entity_type == WorkfrontEntityType.NOTE or any(
        bool(_extract_raw_field(raw, field_name)) for field_name in skill.tainted_fields
    )

    return WorkfrontRecord(
        record_id=record_id,
        dataset_id=skill.dataset_id,
        entity_type=skill.entity_type,
        principal_id=principal_id,
        name=name,
        ref_number=str(raw["referenceNumber"]) if raw.get("referenceNumber") else None,
        parent_id=str(raw["parentID"]) if raw.get("parentID") else None,
        portfolio_id=str(raw["portfolioID"]) if raw.get("portfolioID") else None,
        program_id=str(raw["programID"]) if raw.get("programID") else None,
        project_id=str(raw["projectID"]) if raw.get("projectID") else None,
        status=status_code,
        status_meta=status_meta,
        condition=normalize_condition(raw.get("condition")),
        percent_complete=pct,
        planned_start_date=parse_workfront_datetime(raw.get("plannedStartDate")),
        planned_completion_date=planned_completion,
        projected_completion_date=projected_completion,
        planned_hours=_to_float_or_none(raw.get("plannedHours")),
        actual_hours=_to_float_or_none(raw.get("actualHours")),
        priority=_to_int_or_none(raw.get("priority")),
        owner_name=_extract_owner_name(raw),
        assignee_names=_extract_assignees(raw),
        last_update_date=last_update,
        custom_de_fields=_extract_custom_de_fields(raw, skill),
        projected_hash=projected_hash,
        raw_projected=projected,
        tainted=tainted,
    )
