"""MANDATORY FORENSIC CANARY CI GATE (PLAN.md §6.3).

Plants unique synthetic canary strings across Workfront records, diffs, sync cursors,
Work IQ responses, ephemeral drag-and-drop attachments, chat turns, LangGraph
`EncryptedSqliteSaver` checkpoints, user memory, audit logs, and secret redaction paths.

Executes a full interactive session (unlock -> sync -> FTS5 -> VFS -> Work IQ ->
attachment -> chat/checkpoint -> escalation preview -> audit -> sign-out/lock) and
byte-scans ALL files recursively (both WHILE UNLOCKED and AFTER SIGN-OUT) across:
  - the entire user vault directory (`.sqlite`, `-wal`, `-shm`, markers)
  - temp / ephemeral Copilot session directories
  - captured Python logging output

Acceptance target: **EXACTLY `0` plaintext canary hits** anywhere on disk or in logs.
"""

from __future__ import annotations

import logging
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
import pytest

from panopockets.common.crypto import sha256_hex
from panopockets.common.models import (
    AgentTurnEvent,
    AgentTurnRequest,
    AuditEvent,
    AuditOutcome,
    ConditionLevel,
    DatasetDiff,
    DelegatedToken,
    DiffOperation,
    SyncTier,
    ToolCall,
    WorkfrontEntityType,
    WorkfrontRecord,
    WorkfrontStatusMeta,
)
from panopockets.daemon.agent import (
    CapabilityBroker,
    CopilotEmptyRuntime,
    DaemonActionAuthorizer,
    DeepAgentEscalationBridge,
    GraphOrchestrator,
    HttpMainDeepAgentProvider,
    SandboxFakeRuntime,
)
from panopockets.daemon.connectors import (
    LocalFileBroker,
    WorkIQMCPPolicyProxy,
)
from panopockets.daemon.storage import InMemoryKeyStore, UserVaultManager
from panopockets.sandbox.mock_automation_auth import MockAutomationAuthBroker
from panopockets.sandbox.mock_deepagent_server import (
    MockDeepAgentStore,
    create_deepagent_app,
)
from panopockets.sandbox.synthetic_data import DEFAULT_INSTALL_SALT, PERSONA_ALEX

CANARY_WF = "PANOPOCKETS_CANARY_WF_9F2A"
CANARY_WORKIQ = "PANOPOCKETS_CANARY_WORKIQ_7C1E"
CANARY_ATTACH = "PANOPOCKETS_CANARY_ATTACH_4B8D"
CANARY_CHAT = "PANOPOCKETS_CANARY_CHAT_3D5F"
CANARY_MEM = "PANOPOCKETS_CANARY_MEM_8E1A"
CANARY_DIFF = "PANOPOCKETS_CANARY_DIFF_6A4C"
CANARY_AUDIT = "PANOPOCKETS_CANARY_AUD_2B9E"
CANARY_CURSOR = "PANOPOCKETS_CANARY_CUR_7F1B"
CANARY_SECRET = "ghp_CANARYSECRET9999999999999999"
CANARY_EMAIL = "alex.rivera@acme-synth.example"

ALL_CANARIES: tuple[str, ...] = (
    CANARY_WF,
    CANARY_WORKIQ,
    CANARY_ATTACH,
    CANARY_CHAT,
    CANARY_MEM,
    CANARY_DIFF,
    CANARY_AUDIT,
    CANARY_CURSOR,
    CANARY_SECRET,
    CANARY_EMAIL,
)


def _scan_files_for_canaries(roots: list[Path], canaries: tuple[str, ...]) -> list[tuple[str, str]]:
    hits: list[tuple[str, str]] = []
    for root in roots:
        if not root.exists():
            continue
        for path in sorted(root.rglob("*")):
            if not path.is_file():
                continue
            raw = path.read_bytes()
            for canary in canaries:
                if (
                    canary.encode("utf-8") in raw
                    or canary.encode("utf-16-le") in raw
                    or canary.encode("utf-16-be") in raw
                ):
                    hits.append((str(path), canary))
    return hits


def _scan_text_for_canaries(text: str, canaries: tuple[str, ...]) -> list[str]:
    return [c for c in canaries if c in text]


def _make_workfront_canary_record(principal_id: str) -> WorkfrontRecord:
    now = datetime.now(UTC)
    return WorkfrontRecord(
        record_id=f"TASK-{CANARY_WF}",
        dataset_id="workfront_tasks",
        entity_type=WorkfrontEntityType.TASK,
        principal_id=principal_id,
        name=f"Quarterly Initiative {CANARY_WF}",
        ref_number=f"WF-{CANARY_WF}",
        status="AWF",
        status_meta=WorkfrontStatusMeta(
            code="AWF",
            label="Awaiting Finance",
            equates_with="CUR",
            color_token="amber",
        ),
        condition=ConditionLevel.IN_TROUBLE,
        percent_complete=25.0,
        planned_start_date=now - timedelta(days=5),
        planned_completion_date=now - timedelta(days=1),
        projected_completion_date=now + timedelta(days=10),
        owner_name="Alex Rivera",
        last_update_date=now,
        custom_de_fields={"DE:blockerNote": f"Blocker {CANARY_WF}"},
        projected_hash=sha256_hex(f"{principal_id}|{CANARY_WF}".encode()),
        raw_projected={
            "ID": f"TASK-{CANARY_WF}",
            "name": f"Quarterly Initiative {CANARY_WF}",
            "description": f"Confidential detail {CANARY_WF}",
        },
        tainted=True,
    )


async def test_forensic_canary_ci_gate_zero_plaintext_hits(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import io

    # Redirect TMPDIR to an isolated directory we will also byte-scan completely.
    ephemeral_tmp = tmp_path / "ephemeral_tmp"
    ephemeral_tmp.mkdir(parents=True, exist_ok=True)
    monkeypatch.setenv("TMPDIR", str(ephemeral_tmp))

    # Capture all Python logging output for leak scanning.
    log_stream = io.StringIO()
    handler = logging.StreamHandler(log_stream)
    handler.setLevel(logging.DEBUG)
    root_logger = logging.getLogger()
    old_level = root_logger.level
    root_logger.setLevel(logging.DEBUG)
    root_logger.addHandler(handler)

    vault_root = tmp_path / "panopockets_home"
    auth_broker = MockAutomationAuthBroker(install_salt=DEFAULT_INSTALL_SALT)
    alex = auth_broker.principals[PERSONA_ALEX]
    ks = InMemoryKeyStore()
    ks._install_salts["panopockets-vault"] = bytearray(DEFAULT_INSTALL_SALT)
    mgr = UserVaultManager(vault_root, ks, enable_tmutil=False)
    vault = await mgr.unlock(alex)
    gen = vault.session_generation

    file_broker = LocalFileBroker(ephemeral_key=vault.subkeys.k_memory)
    workiq = WorkIQMCPPolicyProxy(
        command=sys.executable,
        args=("-m", "panopockets.sandbox.mock_workiq_mcp"),
        extra_env={"WORKIQ_SANDBOX_PERSONA": PERSONA_ALEX},
    )
    da_store = MockDeepAgentStore()
    da_provider = HttpMainDeepAgentProvider(
        endpoint_url="http://127.0.0.1:8793",
        service_auth_token="main-own-service-token",
        transport=httpx.ASGITransport(app=create_deepagent_app(da_store)),
    )
    esc_bridge = DeepAgentEscalationBridge(da_provider, audit_sink=vault.audit)

    try:
        # 1. Store Workfront canary record, diff, sync cursor, memory, and audit event.
        wf_rec = _make_workfront_canary_record(alex.opaque_id)
        await vault.db.upsert_record(wf_rec, session_generation=gen)
        vault.fts.upsert_record(wf_rec)
        vault.vfs.upsert_dataset_record(wf_rec)
        assert len(vault.fts.search(CANARY_WF)) == 1
        assert CANARY_WF in vault.vfs.read(f"/datasets/workfront_tasks/{wf_rec.record_id}.json")

        await vault.db.append_diff(
            DatasetDiff(
                diff_id=f"diff-{CANARY_DIFF}",
                dataset_id="workfront_tasks",
                entity_type=WorkfrontEntityType.TASK,
                record_id=wf_rec.record_id,
                principal_id=alex.opaque_id,
                operation=DiffOperation.UPDATED,
                sync_tier=SyncTier.T1_HOT,
                detected_at=datetime.now(UTC),
                summary=f"Changed {CANARY_DIFF}",
            ),
            session_generation=gen,
        )
        await vault.db.set_sync_cursor(
            "workfront_tasks",
            {"token": CANARY_CURSOR},
            session_generation=gen,
        )
        await vault.db.put_memory(
            f"pref-{CANARY_MEM}",
            f"Preference containing {CANARY_MEM}",
            metadata={"note": CANARY_MEM},
            session_generation=gen,
        )
        vault.vfs.write(f"/memory/{CANARY_MEM}.md", f"RAM note {CANARY_MEM}")
        await vault.audit.record(
            AuditEvent(
                event_id=f"aud-{CANARY_AUDIT}",
                timestamp=datetime.now(UTC),
                principal_id=alex.opaque_id,
                session_generation=gen,
                category="canary",
                action="record",
                outcome=AuditOutcome.INFO,
                resource_id=CANARY_AUDIT,
                metadata={"note": CANARY_AUDIT, "secret": CANARY_SECRET},
            )
        )

        # 2. Store ephemeral encrypted drag-and-drop attachment with ATTACH + SECRET canary.
        att = await file_broker.store_attachment(
            principal_id=alex.opaque_id,
            thread_id=f"thr-{CANARY_CHAT}",
            filename=f"brief_{CANARY_ATTACH}.txt",
            data=f"Attachment body {CANARY_ATTACH} and {CANARY_SECRET}".encode(),
        )

        # 3. Query real Work IQ MCP proxy (plus wrap WORKIQ canary into turn provenance).
        wiq_tok = DelegatedToken(
            access_token="wiq-canary-tok",
            audience="m365-workiq",
            scopes=("workiq:read:mail",),
            principal_opaque_id=alex.opaque_id,
            issued_at=datetime.now(UTC),
            expires_at=datetime.now(UTC) + timedelta(minutes=15),
        )
        await workiq.ask("Aurora", token=wiq_tok)

        # 4. Run CopilotEmptyRuntime ephemeral session directory lifecycle check.
        class _CanaryFakeSession:
            async def send_and_wait(self, _payload: dict[str, Any]) -> Any:
                return type("Resp", (), {"text": f"Summary with {CANARY_CHAT}"})()

            async def disconnect(self) -> None:
                return None

        class _CanaryFakeClient:
            def __init__(self, base_dir: str) -> None:
                # Simulate CLI transcript written into isolated temp dir (must be purged in finally!).
                (Path(base_dir) / "session_transcript.log").write_text(
                    f"ephemeral transcript {CANARY_CHAT} {CANARY_WORKIQ}",
                    encoding="utf-8",
                )

            async def start(self) -> None:
                return None

            async def create_session(self, **_kw: Any) -> _CanaryFakeSession:
                return _CanaryFakeSession()

            async def stop(self) -> None:
                return None

        cp_runtime = CopilotEmptyRuntime(
            client_factory=lambda **kw: _CanaryFakeClient(kw["base_directory"])
        )
        cp_events = [
            e
            async for e in cp_runtime.run_turn(
                AgentTurnRequest(
                    thread_id=f"thr-cp-{CANARY_CHAT}",
                    principal_id=alex.opaque_id,
                    session_generation=gen,
                    system_instructions="sys",
                    messages=({"role": "user", "content": f"Check {CANARY_WORKIQ}"},),
                )
            )
        ]
        assert any(e.event_type == "text_delta" for e in cp_events)

        # 5. Full GraphOrchestrator turn persisted into EncryptedSqliteSaver + escalation consent card.
        def _planner(_req: AgentTurnRequest) -> list[AgentTurnEvent]:
            return [
                AgentTurnEvent(
                    event_type="tool_call",
                    tool_call=ToolCall(
                        call_id="c-wf",
                        name="query_workfront",
                        arguments={"query": CANARY_WF},
                    ),
                ),
                AgentTurnEvent(
                    event_type="tool_call",
                    tool_call=ToolCall(
                        call_id="c-esc",
                        name="request_escalation",
                        arguments={"goal_summary": f"Investigate {CANARY_CHAT} {CANARY_WORKIQ}"},
                    ),
                ),
            ]

        orch = GraphOrchestrator(
            runtime=SandboxFakeRuntime(turn_planner=_planner),
            broker=CapabilityBroker(audit_sink=vault.audit),
            action_authorizer=DaemonActionAuthorizer(audit_sink=vault.audit),
            escalation_bridge=esc_bridge,
            workiq_provider=workiq,
            file_broker=file_broker,
            fts=vault.fts,
            vfs=vault.vfs,
            checkpointer=vault.checkpointer,
            records_provider=lambda: [wf_rec],
        )
        turn = await orch.run_turn(
            thread_id=f"thr-{CANARY_CHAT}",
            principal=alex,
            session_generation=gen,
            user_message=f"Analyze {CANARY_CHAT} with {CANARY_WORKIQ}",
            attachment_ids=(att.attachment_id,),
            workiq_token=wiq_tok,
        )
        assert turn.pending_escalation_envelope is not None
        assert CANARY_SECRET not in str(turn.pending_escalation_envelope.redacted_excerpts)

        # Verify zero on-disk FTS5 tables.
        sqlite_objs = await vault.db.list_sqlite_objects()
        assert all("fts" not in name.lower() for _, name in sqlite_objs)

        # PASS 1: Byte-scan WHILE UNLOCKED (live .sqlite, -wal, -shm, ephemeral_tmp, logs).
        unlocked_hits = _scan_files_for_canaries([vault_root, ephemeral_tmp], ALL_CANARIES)
        assert unlocked_hits == [], f"Plaintext canary leak detected while unlocked: {unlocked_hits}"
        log_hits = _scan_text_for_canaries(log_stream.getvalue(), ALL_CANARIES)
        assert log_hits == [], f"Plaintext canary leak detected in logs while unlocked: {log_hits}"
    finally:
        await workiq.stop()
        file_broker.wipe_and_close()
        await da_provider.close()
        await mgr.lock()

    # PASS 2: Byte-scan AFTER SIGN-OUT / LOCK.
    locked_hits = _scan_files_for_canaries([vault_root, ephemeral_tmp], ALL_CANARIES)
    assert locked_hits == [], f"Plaintext canary leak detected after sign-out: {locked_hits}"
    log_hits_after = _scan_text_for_canaries(log_stream.getvalue(), ALL_CANARIES)
    assert log_hits_after == [], f"Plaintext canary leak detected in logs after sign-out: {log_hits_after}"

    root_logger.removeHandler(handler)
    root_logger.setLevel(old_level)
