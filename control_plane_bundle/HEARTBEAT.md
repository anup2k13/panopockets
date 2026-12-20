# PanoPockets — Stage-1 Deterministic Heartbeat Configuration (`HEARTBEAT.md`)

> Stage-1 evaluation runs strictly in pure Python with **zero LLM tokens per sync tick**.
> Alerts are deduplicated by `(dataset_revision, entity_id, rule_id)`.

## Deterministic Rules
```yaml
rules:
  - rule_id: NEW_OVERDUE
    severity: warning
    description: Task or issue plannedCompletionDate passed without reaching an equating Complete status.
    datasets:
      - workfront_tasks
      - workfront_issues
    cooldown_seconds: 3600

  - rule_id: CONDITION_TURNED_AT_RISK_OR_IN_TROUBLE
    severity: critical
    description: Project condition transitioned to at_risk or in_trouble since the previous projected hash.
    datasets:
      - workfront_projects
    cooldown_seconds: 1800

  - rule_id: NEW_APPROVAL_ASSIGNED
    severity: warning
    description: New pending approval assigned to the authenticated user.
    datasets:
      - workfront_approvals
    cooldown_seconds: 900

  - rule_id: DUE_DATE_SLIPPED
    severity: info
    description: projectedCompletionDate moved later than plannedCompletionDate by more than 24 hours.
    datasets:
      - workfront_projects
      - workfront_tasks
    cooldown_seconds: 7200

  - rule_id: TOMBSTONE_REVOKED
    severity: info
    description: Local record was removed after T2 Tombstone Manifest scan or 403/404 revocation purge.
    datasets:
      - workfront_projects
      - workfront_tasks
      - workfront_issues
      - workfront_approvals
      - workfront_notes
    cooldown_seconds: 300
```

## Stage-2 Summary Budget
```yaml
summary_policy:
  enabled: true
  max_daily_llm_summaries: 4
  batch_window_seconds: 900
  min_alerts_for_summary: 3
  require_online_bundle: true
  redact_before_summarize: true
```

## Proactive Digest Guidelines
- Prioritize `critical` condition changes and newly assigned approvals ahead of informational slips.
- Explicitly call out any `TOMBSTONE_REVOKED` items so the user knows stale records were purged.
- Keep digests under 120 words and link back to deterministic Workfront A2UI views.
