"""Stage-1 deterministic HEARTBEAT.md evaluator (0 LLM tokens per sync tick)."""

from __future__ import annotations

import re
import uuid
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, date, datetime, timedelta
from typing import Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field

from panopockets.common.models import (
    ConditionLevel,
    DatasetDiff,
    DiffOperation,
    HeartbeatAlert,
    WorkfrontEntityType,
    WorkfrontRecord,
)
from panopockets.daemon.sync.workfront_models import WorkfrontMetadataAdapter

_YAML_BLOCK_RE = re.compile(r"```yaml\s*\n(.*?)```", flags=re.DOTALL | re.IGNORECASE)
_SEVERITY_RANK: dict[str, int] = {"critical": 0, "warning": 1, "info": 2}


def _utc_now() -> datetime:
    return datetime.now(UTC)


def _ensure_utc(dt: datetime) -> datetime:
    return dt.replace(tzinfo=UTC) if dt.tzinfo is None else dt.astimezone(UTC)


class HeartbeatRuleConfig(BaseModel):
    """Single deterministic rule parsed from HEARTBEAT.md."""

    model_config = ConfigDict(frozen=True, extra="ignore")

    rule_id: str
    severity: Literal["info", "warning", "critical"] = "info"
    description: str = ""
    datasets: tuple[str, ...] = ()
    cooldown_seconds: int = Field(default=3600, ge=0)


class SummaryPolicyConfig(BaseModel):
    """Daily capped LLM digest budget policy parsed from HEARTBEAT.md."""

    model_config = ConfigDict(frozen=True, extra="ignore")

    enabled: bool = True
    max_daily_llm_summaries: int = Field(default=4, ge=0, le=100)
    batch_window_seconds: int = Field(default=900, ge=0)
    min_alerts_for_summary: int = Field(default=3, ge=1)
    require_online_bundle: bool = True
    redact_before_summarize: bool = True


class HeartbeatConfig(BaseModel):
    """Combined deterministic rules and summary budget config from HEARTBEAT.md."""

    model_config = ConfigDict(frozen=True, extra="ignore")

    rules: tuple[HeartbeatRuleConfig, ...] = ()
    summary_policy: SummaryPolicyConfig = Field(default_factory=SummaryPolicyConfig)

    def rule_map(self) -> dict[str, HeartbeatRuleConfig]:
        return {rule.rule_id: rule for rule in self.rules}


def default_heartbeat_config() -> HeartbeatConfig:
    """Built-in defaults aligned with control_plane_bundle/HEARTBEAT.md."""
    return HeartbeatConfig(
        rules=(
            HeartbeatRuleConfig(
                rule_id="NEW_OVERDUE",
                severity="warning",
                description="Task or issue plannedCompletionDate passed without equating Complete.",
                datasets=("workfront_tasks", "workfront_issues"),
                cooldown_seconds=3600,
            ),
            HeartbeatRuleConfig(
                rule_id="CONDITION_TURNED_AT_RISK_OR_IN_TROUBLE",
                severity="critical",
                description="Project condition transitioned to at_risk or in_trouble.",
                datasets=("workfront_projects",),
                cooldown_seconds=1800,
            ),
            HeartbeatRuleConfig(
                rule_id="NEW_APPROVAL_ASSIGNED",
                severity="warning",
                description="New pending approval assigned to the user.",
                datasets=("workfront_approvals",),
                cooldown_seconds=900,
            ),
            HeartbeatRuleConfig(
                rule_id="DUE_DATE_SLIPPED",
                severity="info",
                description="projectedCompletionDate slipped >24h past plannedCompletionDate.",
                datasets=("workfront_projects", "workfront_tasks"),
                cooldown_seconds=7200,
            ),
            HeartbeatRuleConfig(
                rule_id="TOMBSTONE_REVOKED",
                severity="info",
                description="Local record removed after T2 manifest scan or 403/404 revocation.",
                datasets=(
                    "workfront_projects",
                    "workfront_tasks",
                    "workfront_issues",
                    "workfront_approvals",
                    "workfront_notes",
                ),
                cooldown_seconds=300,
            ),
        ),
        summary_policy=SummaryPolicyConfig(),
    )


def parse_heartbeat_markdown(markdown_text: str) -> HeartbeatConfig:
    """Extract YAML rule & summary_policy blocks from Admin-signed HEARTBEAT.md."""
    rules_raw: list[dict[str, Any]] = []
    summary_raw: dict[str, Any] | None = None

    for match in _YAML_BLOCK_RE.finditer(markdown_text):
        loaded = yaml.safe_load(match.group(1))
        if not isinstance(loaded, dict):
            continue
        if isinstance(loaded.get("rules"), list):
            rules_raw.extend(item for item in loaded["rules"] if isinstance(item, dict))
        if isinstance(loaded.get("summary_policy"), dict):
            summary_raw = loaded["summary_policy"]

    if not rules_raw and summary_raw is None:
        return default_heartbeat_config()

    rules = tuple(HeartbeatRuleConfig.model_validate(item) for item in rules_raw)
    policy = (
        SummaryPolicyConfig.model_validate(summary_raw)
        if summary_raw is not None
        else SummaryPolicyConfig()
    )
    return HeartbeatConfig(rules=rules, summary_policy=policy)


@dataclass
class DailyDigestBatch:
    """Batched Stage-2 digest eligible for capped LLM summarization."""

    batch_id: str
    principal_id: str
    created_at: datetime
    alerts: list[HeartbeatAlert]
    remaining_daily_budget: int
    prompt_outline: str


@dataclass
class _BudgetBucket:
    utc_day: date
    used_count: int = 0
    last_digest_at: datetime | None = None
    pending_alerts: list[HeartbeatAlert] = field(default_factory=list)


class HeartbeatEvaluator:
    """Pure-Python Stage-1 rule evaluator with dedup and capped daily LLM digest budget."""

    def __init__(
        self,
        *,
        config: HeartbeatConfig | None = None,
        metadata: WorkfrontMetadataAdapter | None = None,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        self.config = config or default_heartbeat_config()
        self._rules = self.config.rule_map()
        self.metadata = metadata or WorkfrontMetadataAdapter()
        self._clock = clock or _utc_now

        # Exact dedup keys: (dataset_revision, entity_id, rule_id)
        self._seen_dedup_keys: set[str] = set()
        # Cooldown tracking per (principal_id, entity_id, rule_id)
        self._last_rule_fire: dict[tuple[str, str, str], datetime] = {}
        # Daily LLM summary budget per principal_id
        self._budgets: dict[str, _BudgetBucket] = {}

    def update_config(self, config: HeartbeatConfig) -> None:
        """Hot-reload Stage-1 deterministic rules from a newly verified HEARTBEAT.md."""
        self.config = config
        self._rules = self.config.rule_map()

    def _rule_applies(self, rule_id: str, dataset_id: str) -> HeartbeatRuleConfig | None:
        rule = self._rules.get(rule_id)
        if rule is None:
            return None
        if rule.datasets and dataset_id not in rule.datasets:
            return None
        return rule

    def _emit_if_allowed(
        self,
        *,
        rule: HeartbeatRuleConfig,
        dataset_id: str,
        dataset_revision: int,
        entity_id: str,
        principal_id: str,
        title: str,
        summary: str,
        now: datetime,
    ) -> HeartbeatAlert | None:
        dedup_key = f"{dataset_revision}|{entity_id}|{rule.rule_id}"
        if dedup_key in self._seen_dedup_keys:
            return None

        cooldown_key = (principal_id, entity_id, rule.rule_id)
        prev_fire = self._last_rule_fire.get(cooldown_key)
        if (
            prev_fire is not None
            and rule.cooldown_seconds > 0
            and (now - prev_fire).total_seconds() < rule.cooldown_seconds
        ):
            return None

        self._seen_dedup_keys.add(dedup_key)
        self._last_rule_fire[cooldown_key] = now

        alert = HeartbeatAlert(
            alert_id=f"alert-{uuid.uuid4().hex[:12]}",
            rule_id=rule.rule_id,
            dataset_id=dataset_id,
            dataset_revision=dataset_revision,
            entity_id=entity_id,
            principal_id=principal_id,
            severity=rule.severity,
            title=title,
            summary=summary,
            created_at=now,
            acknowledged=False,
            dedup_key=dedup_key,
        )
        bucket = self._budget_bucket(principal_id, now)
        bucket.pending_alerts.append(alert)
        return alert

    def _budget_bucket(self, principal_id: str, now: datetime) -> _BudgetBucket:
        today = _ensure_utc(now).date()
        bucket = self._budgets.get(principal_id)
        if bucket is None or bucket.utc_day != today:
            bucket = _BudgetBucket(utc_day=today)
            self._budgets[principal_id] = bucket
        return bucket

    def evaluate_diffs(
        self,
        *,
        diffs: Sequence[DatasetDiff],
        current_records: Mapping[str, WorkfrontRecord],
        previous_records: Mapping[str, WorkfrontRecord] | None = None,
        now: datetime | None = None,
    ) -> list[HeartbeatAlert]:
        """Evaluate Stage-1 deterministic rules against structured diffs (0 LLM tokens)."""
        ref_now = _ensure_utc(now or self._clock())
        prev_map = previous_records or {}
        emitted: list[HeartbeatAlert] = []

        for diff in diffs:
            # Rule 5: TOMBSTONE_REVOKED
            if diff.operation == DiffOperation.TOMBSTONE:
                rule = self._rule_applies("TOMBSTONE_REVOKED", diff.dataset_id)
                if rule is not None:
                    alert = self._emit_if_allowed(
                        rule=rule,
                        dataset_id=diff.dataset_id,
                        dataset_revision=diff.dataset_revision,
                        entity_id=diff.record_id,
                        principal_id=diff.principal_id,
                        title=f"Removed from cache: {diff.record_id}",
                        summary=diff.summary
                        or "Record was deleted, unassigned, or had permissions revoked.",
                        now=ref_now,
                    )
                    if alert is not None:
                        emitted.append(alert)
                continue

            record = current_records.get(diff.record_id)
            if record is None:
                continue
            prev = prev_map.get(diff.record_id)

            # Rule 1: NEW_OVERDUE (task or issue)
            if record.entity_type in (WorkfrontEntityType.TASK, WorkfrontEntityType.ISSUE):
                rule = self._rule_applies("NEW_OVERDUE", diff.dataset_id)
                if (
                    rule is not None
                    and record.planned_completion_date is not None
                    and _ensure_utc(record.planned_completion_date) < ref_now
                    and not self.metadata.is_complete_status(record.status)
                ):
                    was_already_overdue = (
                        prev is not None
                        and prev.planned_completion_date is not None
                        and _ensure_utc(prev.planned_completion_date) < ref_now
                        and not self.metadata.is_complete_status(prev.status)
                    )
                    if diff.operation == DiffOperation.CREATED or not was_already_overdue:
                        alert = self._emit_if_allowed(
                            rule=rule,
                            dataset_id=diff.dataset_id,
                            dataset_revision=diff.dataset_revision,
                            entity_id=record.record_id,
                            principal_id=record.principal_id,
                            title=f"Overdue {record.entity_type.value}: {record.name}",
                            summary=(
                                f"Planned completion "
                                f"{_ensure_utc(record.planned_completion_date).date().isoformat()} "
                                f"has passed (status: {record.status})."
                            ),
                            now=ref_now,
                        )
                        if alert is not None:
                            emitted.append(alert)

            # Rule 2: CONDITION_TURNED_AT_RISK_OR_IN_TROUBLE (project)
            if record.entity_type == WorkfrontEntityType.PROJECT:
                rule = self._rule_applies("CONDITION_TURNED_AT_RISK_OR_IN_TROUBLE", diff.dataset_id)
                if rule is not None and record.condition in (
                    ConditionLevel.AT_RISK,
                    ConditionLevel.IN_TROUBLE,
                ):
                    prev_cond = prev.condition if prev is not None else ConditionLevel.ON_TARGET
                    escalated = (
                        diff.operation == DiffOperation.CREATED
                        or (
                            prev_cond in (ConditionLevel.ON_TARGET, ConditionLevel.UNKNOWN)
                        )
                        or (
                            prev_cond == ConditionLevel.AT_RISK
                            and record.condition == ConditionLevel.IN_TROUBLE
                        )
                    )
                    if escalated:
                        label = record.condition.value.replace("_", " ").title()
                        alert = self._emit_if_allowed(
                            rule=rule,
                            dataset_id=diff.dataset_id,
                            dataset_revision=diff.dataset_revision,
                            entity_id=record.record_id,
                            principal_id=record.principal_id,
                            title=f"Project {label}: {record.name}",
                            summary=(
                                f"Condition transitioned from {prev_cond.value} to "
                                f"{record.condition.value}."
                            ),
                            now=ref_now,
                        )
                        if alert is not None:
                            emitted.append(alert)

            # Rule 3: NEW_APPROVAL_ASSIGNED
            if record.entity_type == WorkfrontEntityType.APPROVAL:
                rule = self._rule_applies("NEW_APPROVAL_ASSIGNED", diff.dataset_id)
                if (
                    rule is not None
                    and diff.operation == DiffOperation.CREATED
                    and self.metadata.is_pending_approval_status(record.status)
                ):
                    deadline = (
                        _ensure_utc(record.planned_completion_date).date().isoformat()
                        if record.planned_completion_date
                        else "unspecified"
                    )
                    alert = self._emit_if_allowed(
                        rule=rule,
                        dataset_id=diff.dataset_id,
                        dataset_revision=diff.dataset_revision,
                        entity_id=record.record_id,
                        principal_id=record.principal_id,
                        title=f"New approval assigned: {record.name}",
                        summary=f"Pending approval (decision deadline: {deadline}).",
                        now=ref_now,
                    )
                    if alert is not None:
                        emitted.append(alert)

            # Rule 4: DUE_DATE_SLIPPED (>24h beyond plannedCompletionDate)
            if record.entity_type in (WorkfrontEntityType.PROJECT, WorkfrontEntityType.TASK):
                rule = self._rule_applies("DUE_DATE_SLIPPED", diff.dataset_id)
                if (
                    rule is not None
                    and record.planned_completion_date is not None
                    and record.projected_completion_date is not None
                ):
                    slip = _ensure_utc(record.projected_completion_date) - _ensure_utc(
                        record.planned_completion_date
                    )
                    prev_slip = (
                        _ensure_utc(prev.projected_completion_date)
                        - _ensure_utc(prev.planned_completion_date)
                        if (
                            prev is not None
                            and prev.planned_completion_date is not None
                            and prev.projected_completion_date is not None
                        )
                        else timedelta(0)
                    )
                    if slip > timedelta(hours=24) and (
                        diff.operation == DiffOperation.CREATED or slip > prev_slip
                    ):
                        hours = int(slip.total_seconds() // 3600)
                        alert = self._emit_if_allowed(
                            rule=rule,
                            dataset_id=diff.dataset_id,
                            dataset_revision=diff.dataset_revision,
                            entity_id=record.record_id,
                            principal_id=record.principal_id,
                            title=f"Due date slipped (+{hours}h): {record.name}",
                            summary=(
                                f"Projected completion exceeds planned completion by {hours} hours."
                            ),
                            now=ref_now,
                        )
                        if alert is not None:
                            emitted.append(alert)

        return emitted

    def remaining_daily_summary_budget(
        self,
        principal_id: str,
        *,
        now: datetime | None = None,
    ) -> int:
        ref_now = _ensure_utc(now or self._clock())
        bucket = self._budget_bucket(principal_id, ref_now)
        return max(0, self.config.summary_policy.max_daily_llm_summaries - bucket.used_count)

    def build_eligible_digest(
        self,
        principal_id: str,
        *,
        now: datetime | None = None,
        online_bundle: bool = True,
    ) -> DailyDigestBatch | None:
        """Consume 1 daily summary slot and return a batched digest if policy allows."""
        policy = self.config.summary_policy
        if not policy.enabled:
            return None
        if policy.require_online_bundle and not online_bundle:
            return None

        ref_now = _ensure_utc(now or self._clock())
        bucket = self._budget_bucket(principal_id, ref_now)
        if bucket.used_count >= policy.max_daily_llm_summaries:
            return None
        if len(bucket.pending_alerts) < policy.min_alerts_for_summary:
            return None
        if (
            bucket.last_digest_at is not None
            and policy.batch_window_seconds > 0
            and (ref_now - bucket.last_digest_at).total_seconds() < policy.batch_window_seconds
        ):
            return None

        ordered = sorted(
            bucket.pending_alerts,
            key=lambda a: (_SEVERITY_RANK.get(a.severity, 9), a.created_at),
        )
        bucket.pending_alerts.clear()
        bucket.used_count += 1
        bucket.last_digest_at = ref_now

        outline_lines = [
            f"- [{a.severity.upper()}] ({a.rule_id}) {a.title}: {a.summary}"
            for a in ordered
        ]
        remaining = max(0, policy.max_daily_llm_summaries - bucket.used_count)
        return DailyDigestBatch(
            batch_id=f"digest-{uuid.uuid4().hex[:12]}",
            principal_id=principal_id,
            created_at=ref_now,
            alerts=ordered,
            remaining_daily_budget=remaining,
            prompt_outline="\n".join(outline_lines),
        )
