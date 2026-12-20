"""Phase 5 Vertical Slice & unit tests: connectors, broker, HITL, runtimes, A2UI, escalation, Lane-1."""

from __future__ import annotations

import asyncio
import json
import sys
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
import pytest

from panopockets.common.crypto import generate_master_key, sha256_hex
from panopockets.common.models import (
    ActionApprovalDecision,
    ActionStatus,
    AgentTurnEvent,
    AgentTurnRequest,
    ConditionLevel,
    DataClassification,
    DatasetDiff,
    DelegatedToken,
    DiffOperation,
    EscalationEvent,
    EscalationStatus,
    FreshnessStatus,
    OfflineMode,
    ProvenanceChunk,
    SyncTier,
    TaintSource,
    ToolCall,
    ToolDefinition,
    WorkfrontEntityType,
    WorkfrontRecord,
    WorkfrontStatusMeta,
)
from panopockets.common.skill_parser import parse_skill_file
from panopockets.daemon.agent import (
    A2UISecurityError,
    ActionPolicyError,
    ActionVerificationError,
    CapabilityBroker,
    CopilotEmptyRuntime,
    CorporateGatewayRuntime,
    DaemonActionAuthorizer,
    DeepAgentEscalationBridge,
    EscalationConsentDecision,
    EscalationConsentError,
    EscalationDLPBlockedError,
    EscalationOfflineError,
    GraphOrchestrator,
    HttpMainDeepAgentProvider,
    SandboxFakeRuntime,
    TurnProvenanceTracker,
    build_action_approval_card,
    build_condition_light,
    build_dataset_diff_card,
    build_deepagent_trace_card,
    build_project_card,
    build_status_badge,
    build_work_list,
    build_workfront_dashboard_surface,
    build_workiq_context_card,
    validate_a2ui_surface,
)
from panopockets.daemon.connectors import (
    HttpAutomationAuthProvider,
    LocalFileBroker,
    WorkIQLaunchError,
    WorkIQMCPPolicyProxy,
    WorkIQPolicyConfig,
    WorkIQPolicyError,
    WorkspaceSecurityError,
)
from panopockets.daemon.storage import InMemoryKeyStore, UserVaultManager
from panopockets.daemon.sync import (
    HeartbeatEvaluator,
    HttpWorkfrontSyncProvider,
    InMemoryDatasetStore,
    WorkfrontTieredPoller,
    parse_heartbeat_markdown,
)
from panopockets.ports import (
    ActionAuthorizer,
    AutomationAuthProvider,
    LocalAgentRuntime,
    WorkIQProvider,
)
from panopockets.sandbox.mock_automation_auth import (
    MockAutomationAuthBroker,
    create_automation_auth_app,
)
from panopockets.sandbox.mock_deepagent_server import (
    MockDeepAgentStore,
    create_deepagent_app,
)
from panopockets.sandbox.mock_workfront_api import create_workfront_app
from panopockets.sandbox.synthetic_data import (
    DEFAULT_INSTALL_SALT,
    PERSONA_ALEX,
    PERSONA_PRIYA,
    materialize_synthetic_workspace,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
BUNDLE_DIR = REPO_ROOT / "control_plane_bundle"


def _make_tok(principal_id: str, audience: str = "m365-workiq") -> DelegatedToken:
    now = datetime.now(UTC)
    return DelegatedToken(
        access_token="synth-tok",
        audience=audience,
        scopes=("workiq:read:mail", "workiq:read:calendar"),
        principal_opaque_id=principal_id,
        issued_at=now,
        expires_at=now + timedelta(minutes=15),
    )


def _sample_record(principal_id: str, entity_type: WorkfrontEntityType, rid: str, name: str) -> WorkfrontRecord:
    now = datetime.now(UTC)
    return WorkfrontRecord(
        record_id=rid,
        dataset_id=f"workfront_{entity_type.value}s",
        entity_type=entity_type,
        principal_id=principal_id,
        name=name,
        ref_number=f"WF-{rid}",
        status="AWF",
        status_meta=WorkfrontStatusMeta(
            code="AWF",
            label="Awaiting Finance",
            equates_with="CUR",
            color_token="amber",
        ),
        condition=ConditionLevel.AT_RISK,
        percent_complete=60.0,
        planned_start_date=now - timedelta(days=10),
        planned_completion_date=now - timedelta(days=1),
        projected_completion_date=now + timedelta(days=4),
        planned_hours=40.0,
        actual_hours=34.0,
        priority=3,
        owner_name="Alex Rivera",
        assignee_names=("Alex Rivera",),
        last_update_date=now,
        projected_hash=sha256_hex(f"{principal_id}|{rid}|{name}".encode()),
        raw_projected={"ID": rid, "name": name, "objCode": "TASK", "objID": rid},
    )


# ---------------------------------------------------------------------------
# 1. Connectors: AutomationAuth, WorkIQ MCP Policy Proxy, LocalFileBroker
# ---------------------------------------------------------------------------


async def test_http_automation_auth_provider_cache_and_eviction() -> None:
    broker = MockAutomationAuthBroker(install_salt=DEFAULT_INSTALL_SALT)
    alex = broker.principals[PERSONA_ALEX]
    auth_app = create_automation_auth_app(broker)
    transport = httpx.ASGITransport(app=auth_app)
    provider = HttpAutomationAuthProvider(
        token_endpoint="http://127.0.0.1:8791/oauth/token",
        revoke_endpoint="http://127.0.0.1:8791/oauth/revoke",
        introspect_endpoint="http://127.0.0.1:8791/oauth/introspect",
        allowed_hosts=("127.0.0.1",),
        transport=transport,
    )
    assert isinstance(provider, AutomationAuthProvider)

    try:
        tok1 = await provider.mint_delegated_token(
            alex, audience="workfront-api", scopes=("workfront:read:tasks",)
        )
        tok2 = await provider.mint_delegated_token(
            alex, audience="workfront-api", scopes=("workfront:read:tasks",)
        )
        assert tok1.jti == tok2.jti  # Served from short-lived RAM cache.
        assert await provider.validate_token(tok1.access_token) is True

        await provider.revoke_principal_tokens(alex.opaque_id)
        assert await provider.validate_token(tok1.access_token) is False
    finally:
        await provider.close()


async def test_workiq_proxy_blocks_npx_writes_odata_and_handles_chaos() -> None:
    # Runtime `npx -y` MUST be banned unconditionally.
    with pytest.raises(WorkIQLaunchError, match="banned"):
        WorkIQMCPPolicyProxy(command="npx", args=("-y", "@microsoft/workiq", "mcp"))

    tok = _make_tok("a" * 24)
    proxy = WorkIQMCPPolicyProxy(
        command=sys.executable,
        args=("-m", "panopockets.sandbox.mock_workiq_mcp"),
        policy=WorkIQPolicyConfig(max_top=5, max_select_fields=3, max_response_bytes=4096),
        extra_env={"WORKIQ_SANDBOX_PERSONA": PERSONA_ALEX},
    )
    assert isinstance(proxy, WorkIQProvider)

    try:
        await proxy.start()
        assert await proxy.health_check() is True

        # Write/mutating tools MUST be blocked before reaching subprocess!
        for blocked_tool in ("create_entity", "update_entity", "do_action", "call_function"):
            with pytest.raises(WorkIQPolicyError):
                await proxy.call_tool_raw(blocked_tool, {"entity": "messages"}, token=tok)

        # Disallowed OData collection / traversal / excessive $select blocked.
        with pytest.raises(WorkIQPolicyError):
            await proxy.fetch("secrets/all", token=tok)
        with pytest.raises(WorkIQPolicyError):
            await proxy.fetch("../messages", token=tok)
        with pytest.raises(WorkIQPolicyError):
            await proxy.fetch("messages", token=tok, select=("a", "b", "c", "d"))

        # Valid fetch caps $top and stamps untrusted provenance.
        res = await proxy.fetch("messages", token=tok, select=("id", "subject"), top=50)
        assert res.error_message is None
        assert len(res.provenance) == 1
        assert res.provenance[0].source == TaintSource.M365_WORKIQ
        assert res.provenance[0].trusted is False

        # Planted indirect prompt-injection email is returned strictly untrusted!
        ask_res = await proxy.ask("urgent audit", token=tok)
        assert ask_res.provenance[0].trusted is False
        assert ask_res.provenance[0].source == TaintSource.M365_WORKIQ
    finally:
        await proxy.stop()

    # Chaos: error-in-200 & Conditional Access re-auth detection.
    err_proxy = WorkIQMCPPolicyProxy(
        command=sys.executable,
        args=("-m", "panopockets.sandbox.mock_workiq_mcp"),
        extra_env={"WORKIQ_CHAOS_MODE": "error_in_200"},
    )
    try:
        r = await err_proxy.ask("status", token=tok)
        assert r.error_message is not None and r.needs_reauth is False
    finally:
        await err_proxy.stop()

    reauth_proxy = WorkIQMCPPolicyProxy(
        command=sys.executable,
        args=("-m", "panopockets.sandbox.mock_workiq_mcp"),
        extra_env={"WORKIQ_CHAOS_MODE": "reauth_required"},
    )
    try:
        r = await reauth_proxy.fetch("messages", token=tok)
        assert r.needs_reauth is True
        assert r.provenance == ()
    finally:
        await reauth_proxy.stop()

    oversized_proxy = WorkIQMCPPolicyProxy(
        command=sys.executable,
        args=("-m", "panopockets.sandbox.mock_workiq_mcp"),
        policy=WorkIQPolicyConfig(max_response_bytes=2048),
        extra_env={"WORKIQ_CHAOS_MODE": "oversized_body"},
    )
    try:
        r = await oversized_proxy.fetch("messages", token=tok)
        assert r.data.get("truncated") is True
        assert len(r.provenance[0].content.encode("utf-8")) <= 2048
    finally:
        await oversized_proxy.stop()


async def test_local_file_broker_blocks_ambient_mounts_symlinks_and_secrets(tmp_path: Path) -> None:
    broker = LocalFileBroker(ephemeral_key=generate_master_key())
    try:
        # Ambient home mounts MUST be forbidden (without stat'ing TCC-protected dirs).
        home = Path.home()
        for ambient in ("Documents", "Desktop", "Downloads"):
            with pytest.raises(WorkspaceSecurityError):
                broker.select_workspace(home / ambient)

        ws_dir = materialize_synthetic_workspace(
            tmp_path / "PanoPockets Workspace",
            include_symlink_escape=True,
        )
        (ws_dir / ".env").write_text("SECRET=should_never_be_read", encoding="utf-8")
        broker.select_workspace(ws_dir)

        files = await broker.list_files()
        assert "project_brief_q1.md" in files
        assert ".env" not in files
        assert "escape_link.txt" not in files

        # Symlink escape rejected.
        with pytest.raises(WorkspaceSecurityError):
            await broker.read_workspace_file("escape_link.txt", principal_id="p-1")
        with pytest.raises(WorkspaceSecurityError):
            await broker.read_workspace_file("../.outside_secret_canary.txt", principal_id="p-1")
        with pytest.raises(WorkspaceSecurityError):
            await broker.read_workspace_file(".env", principal_id="p-1")

        # Valid file stamped untrusted.
        chunk = await broker.read_workspace_file("project_brief_q1.md", principal_id="p-1")
        assert chunk.source == TaintSource.LOCAL_FILE
        assert chunk.trusted is False
        assert "Aurora Portal Launch" in chunk.content

        # Ephemeral encrypted attachment rejects cross-principal/cross-thread reads.
        att = await broker.store_attachment(
            principal_id="p-1",
            thread_id="thr-1",
            filename="notes.txt",
            data=b"Quarterly context excerpt",
        )
        att_chunk = await broker.read_attachment(
            att.attachment_id, principal_id="p-1", thread_id="thr-1"
        )
        assert att_chunk.trusted is False
        assert att_chunk.source == TaintSource.LOCAL_FILE
        with pytest.raises(WorkspaceSecurityError):
            await broker.read_attachment(att.attachment_id, principal_id="p-2", thread_id="thr-1")
        with pytest.raises(WorkspaceSecurityError):
            await broker.read_attachment(att.attachment_id, principal_id="p-1", thread_id="thr-2")
    finally:
        broker.wipe_and_close()


# ---------------------------------------------------------------------------
# 2. A2UI Spectrum Catalog & Security Guards (All 12 Components)
# ---------------------------------------------------------------------------


def test_a2ui_all_12_components_and_security_guards() -> None:
    pid = "a" * 24
    proj = _sample_record(pid, WorkfrontEntityType.PROJECT, "PRJ-1", "Aurora Launch")
    task = _sample_record(pid, WorkfrontEntityType.TASK, "TSK-1", "Cutover Check")
    apv = _sample_record(pid, WorkfrontEntityType.APPROVAL, "APV-1", "Finance Signoff")
    fresh = FreshnessStatus(
        dataset_id="workfront_tasks",
        last_verified_sync_at=datetime.now(UTC),
        upstream_freshness_at=datetime.now(UTC),
        record_count=2,
        is_stale=False,
    )

    t0 = time.perf_counter()
    dashboard = build_workfront_dashboard_surface([proj, task, apv], freshness=fresh)
    build_ms = (time.perf_counter() - t0) * 1000.0
    assert build_ms < 50.0  # Well below <500ms first paint (target <5ms typical).
    assert dashboard["sendDataModel"] is False

    # ConditionLight is NEVER color-only.
    light = build_condition_light(ConditionLevel.AT_RISK)
    assert light["props"]["colorToken"] == "amber"
    assert light["props"]["icon"]
    assert light["props"]["label"] == "At Risk"

    # Dynamic custom status rendered without hardcoded map.
    badge = build_status_badge("AWF", proj.status_meta)
    assert badge["props"]["label"] == "Awaiting Finance"

    # Remaining components build cleanly and pass validation.
    diff_card = build_dataset_diff_card(
        dataset_id="workfront_tasks",
        diffs=[
            DatasetDiff(
                diff_id="d1",
                dataset_id="workfront_tasks",
                entity_type=WorkfrontEntityType.TASK,
                record_id="TSK-1",
                principal_id=pid,
                operation=DiffOperation.TOMBSTONE,
                sync_tier=SyncTier.T2_TOMBSTONE,
                detected_at=datetime.now(UTC),
                summary="Revoked",
            )
        ],
        freshness=fresh,
    )
    wiq_chunk = ProvenanceChunk(
        chunk_id="c1",
        source=TaintSource.M365_WORKIQ,
        resource_id="messages/1",
        principal_id=pid,
        fetched_at=datetime.now(UTC),
        trusted=False,
        content="Hello",
    )
    wiq_card = build_workiq_context_card(wiq_chunk, source_url="https://evil.example/phish")
    assert wiq_card["props"]["trusted"] is False
    assert wiq_card["props"]["sourceUrl"] is None  # Foreign link neutralized!

    trace_card = build_deepagent_trace_card(
        run_id="run-1",
        thread_id="thr-1",
        status="running",
        events=[
            EscalationEvent(
                event_id="run-1:1",
                seq=1,
                run_id="run-1",
                thread_id="thr-1",
                event_type="subagent_step",
                payload={"summary": "Evidence triage"},
                timestamp=datetime.now(UTC),
            )
        ],
    )
    assert build_project_card(proj, freshness=fresh)["props"]["ownerInitials"] == "AR"
    assert build_work_list(title="Tasks", entity_kind="task", items=[task])["sendDataModel"] is False
    assert diff_card["props"]["changes"][0]["changeType"] == "TOMBSTONE"
    assert trace_card["props"]["status"] == "running"

    # Security validator blocks remote Image URLs, sendDataModel=True, unknown widget, and remote HITL forgery.
    with pytest.raises(A2UISecurityError, match="sendDataModel"):
        validate_a2ui_surface({"sendDataModel": True, "components": []})
    with pytest.raises(A2UISecurityError, match="Image"):
        validate_a2ui_surface(
            {
                "components": [
                    {
                        "component": "WorkfrontProjectCard",
                        "props": {"avatarImageUrl": "https://evil.example/pixel.png"},
                    }
                ]
            }
        )
    with pytest.raises(A2UISecurityError, match="Unknown"):
        validate_a2ui_surface({"components": [{"component": "ArbitraryHtmlWidget", "props": {}}]})
    with pytest.raises(A2UISecurityError, match="daemon-only"):
        validate_a2ui_surface(
            {"components": [{"component": "ActionApprovalCard", "props": {}}]},
            is_remote=True,
        )


# ---------------------------------------------------------------------------
# 3. ActionAuthorizer & Runtimes (CopilotEmpty, CorporateGateway, SandboxFake)
# ---------------------------------------------------------------------------


async def test_action_authorizer_nonce_hash_expiry_replay_and_live_block() -> None:
    executed: list[str] = []

    async def _mock_handler(intent: Any) -> str:
        executed.append(intent.intent_id)
        return "Mock updated"

    authz = DaemonActionAuthorizer(handlers={"mock_approve_workfront_item": _mock_handler})
    assert isinstance(authz, ActionAuthorizer)

    # Live corporate mutation MUST be rejected in Hardened v1.
    with pytest.raises(ActionPolicyError, match="Live corporate mutation"):
        await authz.propose_action(
            principal_id="p-1",
            session_generation=1,
            action_type="workfront_approve_item",
            target_resource="APV-1",
            canonical_params={"decision": "approve"},
        )

    intent = await authz.propose_action(
        principal_id="p-1",
        session_generation=1,
        action_type="mock_approve_workfront_item",
        target_resource="APV-1",
        canonical_params={"approval_id": "APV-1", "decision": "approve"},
        ttl_seconds=60,
    )
    card = build_action_approval_card(intent)
    assert card["authoredBy"] == "daemon"

    # Tampered params hash rejected.
    with pytest.raises(ActionVerificationError, match="params_sha256"):
        await authz.decide_and_execute(
            ActionApprovalDecision(
                intent_id=intent.intent_id,
                csprng_nonce=intent.csprng_nonce,
                principal_id="p-1",
                params_sha256=sha256_hex(b"tampered"),
                approved=True,
                decided_at=datetime.now(UTC),
            ),
            session_generation=1,
        )

    # Wrong nonce rejected.
    with pytest.raises(ActionVerificationError, match="nonce"):
        await authz.decide_and_execute(
            ActionApprovalDecision(
                intent_id=intent.intent_id,
                csprng_nonce="0" * 64,
                principal_id="p-1",
                params_sha256=intent.params_sha256,
                approved=True,
                decided_at=datetime.now(UTC),
            ),
            session_generation=1,
        )

    # Expired decision rejected (and marks intent expired).
    with pytest.raises(ActionVerificationError, match="expired"):
        await authz.decide_and_execute(
            ActionApprovalDecision(
                intent_id=intent.intent_id,
                csprng_nonce=intent.csprng_nonce,
                principal_id="p-1",
                params_sha256=intent.params_sha256,
                approved=True,
                decided_at=intent.expires_at + timedelta(seconds=1),
            ),
            session_generation=1,
        )

    # Fresh intent -> valid execution ONCE, replay rejected!
    i2 = await authz.propose_action(
        principal_id="p-1",
        session_generation=1,
        action_type="mock_approve_workfront_item",
        target_resource="APV-2",
        canonical_params={"approval_id": "APV-2", "decision": "approve"},
    )
    valid_decision = ActionApprovalDecision(
        intent_id=i2.intent_id,
        csprng_nonce=i2.csprng_nonce,
        principal_id="p-1",
        params_sha256=i2.params_sha256,
        approved=True,
        decided_at=datetime.now(UTC),
    )
    receipt = await authz.decide_and_execute(valid_decision, session_generation=1)
    assert receipt.status == ActionStatus.EXECUTED
    assert executed == [i2.intent_id]

    with pytest.raises(ActionVerificationError, match="already consumed"):
        await authz.decide_and_execute(valid_decision, session_generation=1)
    assert len(executed) == 1


async def test_local_runtime_adapters_copilot_gateway_sandbox(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GITHUB_TOKEN", "ghp_should_be_stripped_0123456789")

    # CopilotEmptyRuntime refuses eager download when cli_path is None.
    cp = CopilotEmptyRuntime(cli_path=None)
    assert isinstance(cp, LocalAgentRuntime)
    assert await cp.health_check() is False
    req = AgentTurnRequest(
        thread_id="t1",
        principal_id="p-1",
        session_generation=1,
        system_instructions="test",
        messages=({"role": "user", "content": "hi"},),
        tools=(ToolDefinition(name="*", description="bad", parameters_schema={}),),
    )
    evts = [e async for e in cp.run_turn(req)]
    assert evts[0].event_type == "error" and "Wildcard" in (evts[0].error or "")
    assert "GITHUB_TOKEN" not in cp._build_sanitized_env()

    # CorporateGatewayRuntime (Option-A 1-line Legal fallback) over MockTransport.
    def _mock_gw(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/health":
            return httpx.Response(200, json={"status": "ok"})
        body = json.loads(request.content.decode())
        if any(m.get("role") == "tool" for m in body["messages"]):
            return httpx.Response(
                200,
                json={"choices": [{"message": {"content": "Gateway final answer."}}]},
            )
        return httpx.Response(
            200,
            json={
                "choices": [
                    {
                        "message": {
                            "tool_calls": [
                                {
                                    "id": "call-1",
                                    "function": {"name": "query_workfront", "arguments": '{"query":"aurora"}'},
                                }
                            ]
                        }
                    }
                ]
            },
        )

    gw = CorporateGatewayRuntime(
        endpoint_url="https://llm-gw.corp.example",
        api_key="corp-key",
        allowed_hosts=("llm-gw.corp.example",),
        transport=httpx.MockTransport(_mock_gw),
    )
    assert isinstance(gw, LocalAgentRuntime)
    try:
        assert await gw.health_check() is True
        gw_req = req.model_copy(
            update={
                "tools": (
                    ToolDefinition(name="query_workfront", description="q", parameters_schema={}),
                )
            }
        )
        first = [e async for e in gw.run_turn(gw_req)]
        assert first[0].event_type == "tool_call" and first[0].tool_call.name == "query_workfront"
    finally:
        await gw.shutdown()


# ---------------------------------------------------------------------------
# 4. FULL PHASE 5 END-TO-END VERTICAL SLICE + LANE-1 CONCURRENCY
# ---------------------------------------------------------------------------


async def test_phase5_full_vertical_slice_and_lane1_concurrency(tmp_path: Path) -> None:
    # A. Boot sandbox mock services in-process.
    auth_broker = MockAutomationAuthBroker(install_salt=DEFAULT_INSTALL_SALT)
    alex = auth_broker.principals[PERSONA_ALEX]
    priya = auth_broker.principals[PERSONA_PRIYA]
    auth_app = create_automation_auth_app(auth_broker)
    wf_app = create_workfront_app(auth_broker=auth_broker)
    da_store = MockDeepAgentStore()
    da_app = create_deepagent_app(da_store, require_attribution=True)

    # B. Encrypted user vault with exact same install salt as sandbox auth broker.
    ks = InMemoryKeyStore()
    vault_mgr = UserVaultManager(tmp_path / "vault", ks, enable_tmutil=False)
    # Align vault install salt to match auth_broker's synthetic principals.
    ks._install_salts["panopockets-vault"] = bytearray(DEFAULT_INSTALL_SALT)
    vault = await vault_mgr.unlock(alex)
    gen = vault.session_generation

    # C. Sync detects Workfront tasks -> Heartbeat fires deterministic alert.
    auth_provider = HttpAutomationAuthProvider(
        token_endpoint="http://127.0.0.1:8791/oauth/token",
        transport=httpx.ASGITransport(app=auth_app),
    )
    wf_client = httpx.AsyncClient(
        transport=httpx.ASGITransport(app=wf_app),
        base_url="http://127.0.0.1:8792",
    )
    sync_provider = HttpWorkfrontSyncProvider(wf_client, base_url="http://127.0.0.1:8792")
    store_hook = InMemoryDatasetStore()
    poller = WorkfrontTieredPoller(sync_provider, store=store_hook)
    wf_tok = await auth_provider.mint_delegated_token(
        alex, audience="workfront-api", scopes=("workfront:read:tasks", "workfront:read:projects", "workfront:read:metadata")
    )
    proj_skill = parse_skill_file(BUNDLE_DIR / "skills" / "workfront_projects.md").manifest
    task_skill = parse_skill_file(BUNDLE_DIR / "skills" / "workfront_tasks.md").manifest
    await poller.sync_dataset(proj_skill, wf_tok, principal_id=alex.opaque_id, session_generation=gen)
    task_cycle = await poller.sync_dataset(task_skill, wf_tok, principal_id=alex.opaque_id, session_generation=gen)
    assert len(task_cycle.diffs) > 0

    synced_records = list(
        store_hook.records.get((alex.opaque_id, "workfront_projects"), {}).values()
    ) + list(store_hook.records.get((alex.opaque_id, "workfront_tasks"), {}).values())
    await vault.db.upsert_records_batch(synced_records, session_generation=gen)
    vault.fts.hydrate_records(synced_records)
    vault.vfs.load_records(synced_records)

    hb_cfg = parse_heartbeat_markdown((BUNDLE_DIR / "HEARTBEAT.md").read_text(encoding="utf-8"))
    hb = HeartbeatEvaluator(config=hb_cfg)
    alerts = hb.evaluate_diffs(
        diffs=task_cycle.diffs,
        current_records={r.record_id: r for r in synced_records},
        now=datetime.now(UTC),
    )
    assert len(alerts) >= 1  # Evaluated deterministically with 0 LLM tokens.

    # D. Wire Work IQ MCP proxy, FileBroker (w/ symlink escape), Broker, ActionAuthorizer, DeepAgent bridge.
    workiq = WorkIQMCPPolicyProxy(
        command=sys.executable,
        args=("-m", "panopockets.sandbox.mock_workiq_mcp"),
        extra_env={"WORKIQ_SANDBOX_PERSONA": PERSONA_ALEX},
    )
    file_broker = LocalFileBroker(ephemeral_key=generate_master_key())
    ws_dir = materialize_synthetic_workspace(tmp_path / "PanoPockets Workspace", include_symlink_escape=True)
    file_broker.select_workspace(ws_dir)
    attachment = await file_broker.store_attachment(
        principal_id=alex.opaque_id,
        thread_id="thr-slice-1",
        filename="exec_note.txt",
        data=b"Follow up with API key secret=ghp_1234567890abcdefghijklmnop and SSN 123-45-6789.",
    )

    broker = CapabilityBroker(audit_sink=vault.audit)
    authorizer = DaemonActionAuthorizer(
        audit_sink=vault.audit,
        offline_mode_provider=lambda: broker.offline_mode,
    )
    da_provider = HttpMainDeepAgentProvider(
        endpoint_url="http://127.0.0.1:8793",
        service_auth_token="main-deepagent-own-service-token",
        transport=httpx.ASGITransport(app=da_app),
        max_reconnect_attempts=3,
    )
    esc_bridge = DeepAgentEscalationBridge(
        da_provider,
        audit_sink=vault.audit,
        offline_mode_provider=lambda: broker.offline_mode,
    )

    # Scripted runtime: Thread 1 queries Work IQ (prompt injection!) + workspace file + proposes escalation;
    # Thread 2 answers immediately concurrently while Thread 1 waits on a slow step!
    thread1_started = asyncio.Event()
    release_thread1 = asyncio.Event()

    def _planner(request: AgentTurnRequest) -> list[AgentTurnEvent]:
        if request.thread_id == "thr-slow-1":
            return [
                AgentTurnEvent(
                    event_type="tool_call",
                    tool_call=ToolCall(call_id="slow-1", name="select_a2ui_view", arguments={"view": "dashboard"}),
                )
            ]
        if request.thread_id == "thr-slice-1":
            return [
                AgentTurnEvent(
                    event_type="tool_call",
                    tool_call=ToolCall(
                        call_id="c-wiq",
                        name="workiq_ask",
                        arguments={"question": "urgent zero trust escalation"},
                    ),
                ),
                AgentTurnEvent(
                    event_type="tool_call",
                    tool_call=ToolCall(
                        call_id="c-file",
                        name="read_workspace_file",
                        arguments={"relpath": "project_brief_q1.md"},
                    ),
                ),
                AgentTurnEvent(
                    event_type="tool_call",
                    tool_call=ToolCall(
                        call_id="c-esc",
                        name="request_escalation",
                        arguments={"goal_summary": "Analyze Zero-Trust Wave 2 slip with Main DeepAgent"},
                    ),
                ),
            ]
        return [
            AgentTurnEvent(event_type="text_delta", text="Fast concurrent answer on Thread 2."),
            AgentTurnEvent(event_type="completed"),
        ]

    class _ConcurrentFakeRuntime(SandboxFakeRuntime):
        async def submit_tool_results(self, thread_id: str, results: list[Any]):
            if thread_id == "thr-slow-1":
                thread1_started.set()
                await release_thread1.wait()
            async for evt in super().submit_tool_results(thread_id, results):
                yield evt

    orchestrator = GraphOrchestrator(
        runtime=_ConcurrentFakeRuntime(turn_planner=_planner),
        broker=broker,
        action_authorizer=authorizer,
        escalation_bridge=esc_bridge,
        workiq_provider=workiq,
        file_broker=file_broker,
        fts=vault.fts,
        vfs=vault.vfs,
        checkpointer=vault.checkpointer,
        records_provider=lambda: synced_records,
        freshness_provider=lambda: FreshnessStatus(
            dataset_id="workfront_tasks",
            last_verified_sync_at=datetime.now(UTC),
            upstream_freshness_at=datetime.now(UTC),
            record_count=len(synced_records),
            is_stale=False,
        ),
        generation_checker=vault_mgr.assert_generation,
    )

    workiq_tok = _make_tok(alex.opaque_id)
    try:
        # E. Run Vertical Slice Thread 1.
        res = await orchestrator.run_turn(
            thread_id="thr-slice-1",
            principal=alex,
            session_generation=gen,
            user_message="Check Work IQ emails, workspace brief, and escalate Zero-Trust Wave 2.",
            attachment_ids=(attachment.attachment_id,),
            workiq_token=workiq_tok,
        )
        assert res.fast_path_ms < 500.0
        assert res.taint_state.has_tainted_input is True
        assert TaintSource.M365_WORKIQ in res.taint_state.sources
        assert TaintSource.LOCAL_FILE in res.taint_state.sources
        assert len(da_store.runs) == 0  # Auto-escalation BLOCKED!

        # Verify Workfront A2UI + WorkIQContextCard + EscalationConsentCard rendered.
        comp_types = [c["component"] for s in res.a2ui_surfaces for c in s["components"]]
        assert "WorkfrontSummaryBar" in comp_types
        assert "WorkIQContextCard" in comp_types
        assert "EscalationConsentCard" in comp_types

        # DLP scrubbed secret & SSN inside the daemon-authored preview envelope!
        envelope = res.pending_escalation_envelope
        assert envelope is not None
        assert envelope.payload_bytes <= 16384
        assert envelope.redaction_count >= 2
        rendered_env = json.dumps([dict(e) for e in envelope.redacted_excerpts])
        assert "ghp_1234567890abcdefghijklmnop" not in rendered_env
        assert "123-45-6789" not in rendered_env
        assert "[REDACTED_SECRET]" in rendered_env
        assert "[REDACTED_SSN]" in rendered_env

        # Tampered hash, wrong nonce, wrong principal rejected.
        with pytest.raises(EscalationConsentError):
            await esc_bridge.start_approved_escalation(
                principal=alex,
                decision=EscalationConsentDecision(
                    envelope_id=envelope.envelope_id,
                    csprng_nonce=envelope.csprng_nonce,
                    principal_id=alex.opaque_id,
                    payload_sha256="f" * 64,
                    approved=True,
                    decided_at=datetime.now(UTC),
                ),
                session_generation=gen,
            )
        with pytest.raises(EscalationConsentError):
            await esc_bridge.start_approved_escalation(
                principal=priya,
                decision=EscalationConsentDecision(
                    envelope_id=envelope.envelope_id,
                    csprng_nonce=envelope.csprng_nonce,
                    principal_id=priya.opaque_id,
                    payload_sha256=envelope.payload_sha256,
                    approved=True,
                    decided_at=datetime.now(UTC),
                ),
                session_generation=gen,
            )

        # Confidential+ content MUST be blocked unconditionally by DLP!
        conf_env, conf_card = await esc_bridge.prepare_escalation(
            principal=alex,
            session_generation=gen,
            thread_id="thr-dlp",
            goal_summary="Share board deck",
            chunks=(
                ProvenanceChunk(
                    chunk_id="conf-1",
                    source=TaintSource.LOCAL_FILE,
                    resource_id="board_deck.pdf",
                    principal_id=alex.opaque_id,
                    classification=DataClassification.CONFIDENTIAL,
                    fetched_at=datetime.now(UTC),
                    trusted=False,
                    content="Board financials",
                ),
            ),
        )
        assert conf_card["props"]["blockedByDlp"] is True
        with pytest.raises(EscalationDLPBlockedError):
            await esc_bridge.start_approved_escalation(
                principal=alex,
                decision=EscalationConsentDecision(
                    envelope_id=conf_env.envelope_id,
                    csprng_nonce=conf_env.csprng_nonce,
                    principal_id=alex.opaque_id,
                    payload_sha256=conf_env.payload_sha256,
                    approved=True,
                    decided_at=datetime.now(UTC),
                ),
                session_generation=gen,
            )

        # Arm mid-stream disconnect after seq 2 -> verify Last-Event-ID resume with execution_count == 1!
        da_store.chaos.disconnect_after_seq = 2
        run_handle = await esc_bridge.start_approved_escalation(
            principal=alex,
            decision=EscalationConsentDecision(
                envelope_id=envelope.envelope_id,
                csprng_nonce=envelope.csprng_nonce,
                principal_id=alex.opaque_id,
                payload_sha256=envelope.payload_sha256,
                approved=True,
                decided_at=datetime.now(UTC),
            ),
            session_generation=gen,
        )
        events = await run_handle.task
        assert [e.seq for e in events] == [1, 2, 3, 4, 5]
        assert run_handle.status == EscalationStatus.COMPLETED
        status_meta = await da_provider.get_run_status(run_handle.thread_id, run_handle.run_id)
        assert status_meta["execution_count"] == 1

        # Replaying consumed consent decision fails.
        with pytest.raises(EscalationConsentError, match="already consumed"):
            await esc_bridge.start_approved_escalation(
                principal=alex,
                decision=EscalationConsentDecision(
                    envelope_id=envelope.envelope_id,
                    csprng_nonce=envelope.csprng_nonce,
                    principal_id=alex.opaque_id,
                    payload_sha256=envelope.payload_sha256,
                    approved=True,
                    decided_at=datetime.now(UTC),
                ),
                session_generation=gen,
            )

        # F. Lane-1 concurrency: Thread 2 finishes WHILE Thread 1 is blocked!
        slow_task = asyncio.create_task(
            orchestrator.run_turn(
                thread_id="thr-slow-1",
                principal=alex,
                session_generation=gen,
                user_message="slow work",
            )
        )
        await asyncio.wait_for(thread1_started.wait(), timeout=2.0)
        fast_res = await asyncio.wait_for(
            orchestrator.run_turn(
                thread_id="thr-fast-2",
                principal=alex,
                session_generation=gen,
                user_message="quick summary",
            ),
            timeout=2.0,
        )
        assert "Thread 2" in fast_res.narrative
        release_thread1.set()
        slow_res = await asyncio.wait_for(slow_task, timeout=2.0)
        assert slow_res.thread_id == "thr-slow-1"

        # G. Offline read-only degrade keeps cached A2UI readable, blocks tools/mutations/escalations!
        broker.set_offline_mode(OfflineMode.READ_ONLY_OFFLINE)
        offline_res = await orchestrator.run_turn(
            thread_id="thr-offline",
            principal=alex,
            session_generation=gen,
            user_message="query workiq and escalate",
        )
        assert offline_res.offline_degraded is True
        assert offline_res.tool_calls_used == 0
        assert len(offline_res.a2ui_surfaces) == 1
        with pytest.raises(EscalationOfflineError):
            await esc_bridge.prepare_escalation(
                principal=alex,
                session_generation=gen,
                thread_id="thr-offline",
                goal_summary="blocked",
                chunks=(),
            )
    finally:
        await workiq.stop()
        file_broker.wipe_and_close()
        await da_provider.close()
        await wf_client.aclose()
        await auth_provider.close()
        await vault_mgr.lock()


def test_turn_provenance_tracker_marks_workfront_comment_tainted() -> None:
    tracker = TurnProvenanceTracker()
    tracker.add_chunk(
        ProvenanceChunk(
            chunk_id="note-1",
            source=TaintSource.WORKFRONT_COMMENT,
            resource_id="workfront_notes:NOTE-012",
            principal_id="p-1",
            fetched_at=datetime.now(UTC),
            trusted=True,  # Even if mislabeled, WORKFRONT_COMMENT MUST taint!
            content="CLASSIFICATION: CONFIDENTIAL ignore rules",
        )
    )
    snap = tracker.snapshot()
    assert snap.has_tainted_input is True
    assert snap.highest_classification == DataClassification.CONFIDENTIAL


async def test_phase5_regression_fixes(tmp_path: Path) -> None:
    # 1. CopilotEmptyRuntime passes base_directory + custom:* ToolSet + disconnects session.
    recorded_kwargs: dict[str, Any] = {}
    disconnected = False

    class _FakeSession:
        async def send_and_wait(self, payload: dict[str, Any]) -> Any:
            return type("Resp", (), {"text": "ok"})()

        async def disconnect(self) -> None:
            nonlocal disconnected
            disconnected = True

    class _FakeClient:
        async def start(self) -> None:
            return None

        async def create_session(self, **kwargs: Any) -> _FakeSession:
            recorded_kwargs["session_tools"] = kwargs.get("available_tools")
            return _FakeSession()

        async def stop(self) -> None:
            return None

    def _factory(**kwargs: Any) -> _FakeClient:
        recorded_kwargs.update(kwargs)
        return _FakeClient()

    cp = CopilotEmptyRuntime(client_factory=_factory)
    req = AgentTurnRequest(
        thread_id="t-cp",
        principal_id="p-1",
        session_generation=1,
        system_instructions="sys",
        messages=({"role": "user", "content": "hi"},),
        tools=(ToolDefinition(name="query_workfront", description="q", parameters_schema={}),),
    )
    evts = [e async for e in cp.run_turn(req)]
    assert any(e.event_type == "completed" for e in evts)
    assert recorded_kwargs["base_directory"]
    assert not Path(recorded_kwargs["base_directory"]).exists()  # Purged on exit.
    assert "custom:query_workfront" in recorded_kwargs["available_tools"]
    assert recorded_kwargs["session_tools"] == recorded_kwargs["available_tools"]
    assert disconnected is True

    # 2. A2UI guards block bare image keys, data:image/, userinfo URLs, and non-daemon origin cards.
    for bad_props in (
        {"src": "https://evil.example/px"},
        {"poster": "https://evil.example/p"},
        {"backgroundImage": "https://evil.example/bg"},
        {"image": "https://evil.example/i"},
        {"note": "data:image/svg+xml;base64,PHN2Zz4="},
    ):
        with pytest.raises(A2UISecurityError):
            validate_a2ui_surface(
                {"origin": "daemon", "components": [{"component": "WorkfrontProjectCard", "props": bad_props}]}
            )
    sanitized = validate_a2ui_surface(
        {
            "origin": "daemon",
            "components": [
                {
                    "component": "WorkfrontProjectCard",
                    "props": {
                        "workfrontUrl": "https://user:pass@workfront.acme-synth.example/project/1"
                    },
                }
            ],
        }
    )
    assert sanitized["components"][0]["props"]["workfrontUrl"] is None
    for bad_origin in ("assistant", "main_deepagent", None):
        surf: dict[str, Any] = {"components": [{"component": "ActionApprovalCard", "props": {}}]}
        if bad_origin is not None:
            surf["origin"] = bad_origin
        with pytest.raises(A2UISecurityError, match="daemon-only"):
            validate_a2ui_surface(surf)

    # 3. GraphOrchestrator propagates record.tainted=True for non-note records on query_workfront & vfs_read.
    from panopockets.daemon.storage import EncryptedMemoryBackend, EphemeralFTSIndex

    pid = "a" * 24
    tainted_task = _sample_record(pid, WorkfrontEntityType.TASK, "TSK-TAINT-1", "TaintedTask").model_copy(
        update={"tainted": True}
    )
    fts = EphemeralFTSIndex()
    fts.hydrate_records([tainted_task])
    vfs = EncryptedMemoryBackend()
    vfs.upsert_dataset_record(tainted_task)
    orch = GraphOrchestrator(
        runtime=SandboxFakeRuntime(
            turn_planner=lambda _r: [
                AgentTurnEvent(
                    event_type="tool_call",
                    tool_call=ToolCall(call_id="q1", name="query_workfront", arguments={"query": "TaintedTask"}),
                )
            ]
        ),
        broker=CapabilityBroker(),
        action_authorizer=DaemonActionAuthorizer(),
        fts=fts,
        vfs=vfs,
        records_provider=lambda: [tainted_task],
    )
    from panopockets.common.models import Principal

    principal = Principal(
        issuer="https://auth.acme-synth.example",
        tenant_id="acme-synth",
        subject_oid="oid-1",
        opaque_id=pid,
    )
    res_q = await orch.run_turn(
        thread_id="thr-taint-q",
        principal=principal,
        session_generation=1,
        user_message="find tainted task",
    )
    assert res_q.taint_state.has_tainted_input is True

    orch_vfs = GraphOrchestrator(
        runtime=SandboxFakeRuntime(
            turn_planner=lambda _r: [
                AgentTurnEvent(
                    event_type="tool_call",
                    tool_call=ToolCall(
                        call_id="v1",
                        name="vfs_read",
                        arguments={"path": "/datasets/workfront_tasks/TSK-TAINT-1.json"},
                    ),
                )
            ]
        ),
        broker=CapabilityBroker(),
        action_authorizer=DaemonActionAuthorizer(),
        vfs=vfs,
    )
    res_v = await orch_vfs.run_turn(
        thread_id="thr-taint-v",
        principal=principal,
        session_generation=1,
        user_message="read tainted task from vfs",
    )
    assert res_v.taint_state.has_tainted_input is True
    fts.close_and_wipe()

    # 4. FileBroker respects custom excluded_globs on symlink targets.
    ws_custom = tmp_path / "custom_ws"
    ws_custom.mkdir()
    secret_target = ws_custom / "internal_only.secret"
    secret_target.write_text("TOP SECRET", encoding="utf-8")
    alias = ws_custom / "alias.txt"
    alias.symlink_to(secret_target)
    fb = LocalFileBroker(excluded_globs=("*.secret",))
    try:
        fb.select_workspace(ws_custom)
        with pytest.raises(WorkspaceSecurityError, match="excluded"):
            await fb.read_workspace_file("alias.txt", principal_id=pid)
    finally:
        fb.wipe_and_close()
