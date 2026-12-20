"""Phase 6 & 8 tests: IPC auth, Host/Origin blocks, zero config routes, TUF offline degrade, SSE, lockfile, CLI."""

from __future__ import annotations

import asyncio
import hashlib
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient
from typer.testing import CliRunner

from panopockets.cli import app as cli_app
from panopockets.common.crypto import (
    BundleExpiredError,
    BundleIntegrityError,
    BundleRollbackError,
    compute_opaque_principal_id,
)
from panopockets.common.models import (
    ActionApprovalDecision,
    ActionIntent,
    ActionReceipt,
    ActionStatus,
    AuthBindingStatus,
    AuthDomain,
    Environment,
    OfflineMode,
    Principal,
    WorkfrontEntityType,
    WorkfrontRecord,
)
from panopockets.control_plane.tuf_signer import TUFKeyStore, TUFLitePublisher
from panopockets.daemon.app import DaemonServices, create_daemon_app
from panopockets.daemon.bundle_manager import (
    BundleManager,
    OfflineReadOnlyError,
    StaticControlPlaneProvider,
)
from panopockets.daemon.events.sse_bus import SSEBus
from panopockets.daemon.lifecycle import (
    DuplicateDaemonError,
    SingleInstanceLock,
    SleepWakeObserver,
    cleanup_uds_socket,
    prepare_uds_socket_path,
)
from panopockets.daemon.storage import InMemoryKeyStore, UserVaultManager

REPO_ROOT = Path(__file__).resolve().parents[2]
BUNDLE_DIR = REPO_ROOT / "control_plane_bundle"
TEST_IPC_TOKEN = "a" * 64
BASE_URL = "http://127.0.0.1:8765"


class _FakeIdentityProvider:
    def __init__(self, keystore: InMemoryKeyStore) -> None:
        self._ks = keystore
        self._current: Principal | None = None

    def _build(self, persona: str) -> Principal:
        salt = self._ks.get_or_create_install_salt("panopockets-vault")
        oid = f"oid-{persona}"
        iss = "https://auth.acme-synth.example"
        tid = "tenant-acme-synth"
        return Principal(
            issuer=iss,
            tenant_id=tid,
            subject_oid=oid,
            opaque_id=compute_opaque_principal_id(salt, iss, tid, oid),
            display_name=persona.title(),
            email=f"{persona}@acme-synth.example",
        )

    async def get_current_principal(self) -> Principal | None:
        return self._current

    async def authenticate(self, *, persona_hint: str | None = None) -> Principal:
        self._current = self._build(persona_hint or "alex")
        return self._current

    async def verify_bound_identities(
        self,
        principal: Principal,
    ) -> dict[AuthDomain, AuthBindingStatus]:
        return {
            domain: AuthBindingStatus(
                domain=domain,
                authenticated=True,
                identity_summary=principal.display_name,
                tenant_id=principal.tenant_id,
            )
            for domain in AuthDomain
        }

    async def sign_out(self, principal_id: str) -> None:
        del principal_id
        self._current = None


class _FakeActionAuthorizer:
    def __init__(self) -> None:
        self.executions = 0

    async def propose_action(self, **kwargs: Any) -> ActionIntent:
        raise NotImplementedError

    async def get_intent(self, intent_id: str) -> ActionIntent | None:
        del intent_id
        return None

    async def decide_and_execute(
        self,
        decision: ActionApprovalDecision,
        *,
        session_generation: int,
    ) -> ActionReceipt:
        del session_generation
        self.executions += 1
        return ActionReceipt(
            receipt_id="rcpt-1",
            intent_id=decision.intent_id,
            principal_id=decision.principal_id,
            action_type="mock_approve_workfront_item",
            params_sha256=decision.params_sha256,
            status=ActionStatus.EXECUTED if decision.approved else ActionStatus.REJECTED,
            executed_at=datetime.now(UTC),
            idempotency_key=f"idem-{decision.intent_id}",
            result_summary="ok",
        )

    async def expire_stale_intents(self, *, now: datetime | None = None) -> int:
        del now
        return 0

    async def list_pending_intents(self, principal_id: str) -> list[ActionIntent]:
        del principal_id
        return []


class _FakeEscalationBridge:
    def __init__(self) -> None:
        self.approved_count = 0

    async def decide_consent(self, **kwargs: Any) -> dict[str, Any]:
        if kwargs.get("approved"):
            self.approved_count += 1
        return {"run_id": "run-1", "approved": bool(kwargs.get("approved"))}


def _build_bundle_manager(tmp_path: Path, *, now: datetime | None = None) -> tuple[
    BundleManager,
    TUFKeyStore,
    TUFLitePublisher,
    StaticControlPlaneProvider,
]:
    ts = now or datetime.now(UTC)
    store = TUFKeyStore.initialize(tenant_id="acme-synth", environment=Environment.SANDBOX, now=ts)
    pinned = store.current_root_meta()
    pub = TUFLitePublisher(store)
    rel = pub.publish_directory(BUNDLE_DIR, bundle_version=1, now=ts)
    provider = StaticControlPlaneProvider(rel.to_payload())
    mgr = BundleManager(
        trusted_root=pinned,
        current_daemon_version="0.1.0",
        expected_tenant_id="acme-synth",
        expected_environment=Environment.SANDBOX,
        provider=provider,
        state_path=tmp_path / "bundle_state.json",
    )
    mgr.verify_and_activate(rel.to_payload(), now=ts)
    return mgr, store, pub, provider


# ---------------------------------------------------------------------------
# IPC Security: Token, Query-String Ban, Host DNS-Rebinding, Origin, Zero Config
# ---------------------------------------------------------------------------


def test_ipc_auth_host_origin_query_token_and_zero_config_routes(tmp_path: Path) -> None:
    ks = InMemoryKeyStore()
    mgr, _, _, _ = _build_bundle_manager(tmp_path)
    vm = UserVaultManager(tmp_path / "vault", ks, enable_tmutil=False)
    app = create_daemon_app(
        DaemonServices(
            bundle_manager=mgr,
            vault_manager=vm,
            identity_provider=_FakeIdentityProvider(ks),
            ipc_token=TEST_IPC_TOKEN,
        )
    )
    client = TestClient(app, base_url=BASE_URL)
    auth_headers = {"Authorization": f"Bearer {TEST_IPC_TOKEN}"}

    # /health stays minimal & non-secret
    h = client.get("/health")
    assert h.status_code == 200
    assert h.json() == {"status": "ok"}

    # Missing / wrong bearer token -> 401
    assert client.get("/api/v1/status").status_code == 401
    assert client.get("/api/v1/status", headers={"Authorization": "Bearer wrong"}).status_code == 401

    # Query-string tokens strictly rejected (even if header is valid!)
    for qp in ("token", "access_token", "bearer", "ipc_token", "auth"):
        r = client.get(f"/api/v1/status?{qp}={TEST_IPC_TOKEN}", headers=auth_headers)
        assert r.status_code == 401

    # DNS-rebinding Host header rejected -> 403
    assert (
        client.get("/api/v1/status", headers={**auth_headers, "Host": "evil.attacker.example"}).status_code
        == 403
    )
    assert (
        client.get("/api/v1/status", headers={**auth_headers, "Host": "127.0.0.1.nip.io:8765"}).status_code
        == 403
    )

    # Foreign Origin & Origin: null rejected -> 403
    assert (
        client.get("/api/v1/status", headers={**auth_headers, "Origin": "https://evil.example"}).status_code
        == 403
    )
    assert (
        client.get("/api/v1/status", headers={**auth_headers, "Origin": "null"}).status_code
        == 403
    )

    # Approved local Origin & valid bearer token -> 200 + security headers
    ok = client.get(
        "/api/v1/status",
        headers={**auth_headers, "Origin": "http://127.0.0.1:5173"},
    )
    assert ok.status_code == 200
    assert ok.headers["x-content-type-options"] == "nosniff"
    assert ok.headers["x-frame-options"] == "DENY"
    assert ok.headers["referrer-policy"] == "no-referrer"
    assert ok.headers["cache-control"] == "no-store"

    # Zero end-user configuration/settings/skills/endpoint routes exist -> 404
    for forbidden_path in (
        "/api/v1/settings",
        "/api/v1/config",
        "/api/v1/skills",
        "/api/v1/skills/workfront_tasks",
        "/api/v1/prompts",
        "/api/v1/endpoints",
    ):
        assert client.get(forbidden_path, headers=auth_headers).status_code == 404
        assert client.put(forbidden_path, headers=auth_headers, json={}).status_code == 404

    # Ambient home mounts rejected -> 403
    assert client.post("/api/v1/auth/login", headers=auth_headers, json={"persona_hint": "alex"}).status_code == 200
    for subdir in ("Documents", "Desktop", "Downloads"):
        resp = client.post(
            "/api/v1/workspace/select",
            headers=auth_headers,
            json={"path": str(Path.home() / subdir)},
        )
        assert resp.status_code == 403


# ---------------------------------------------------------------------------
# TUF-Lite BundleManager Rollback, Tamper, Extra File & Offline Read-Only Degrade
# ---------------------------------------------------------------------------


async def test_bundle_manager_rejects_tamper_rollback_extra_and_degrades_offline(
    tmp_path: Path,
) -> None:
    now = datetime.now(UTC)
    mgr, _, pub, _ = _build_bundle_manager(tmp_path, now=now)
    r1 = pub.releases[1]
    r2 = pub.publish_directory(BUNDLE_DIR, bundle_version=2, now=now)
    mgr.verify_and_activate(r2.to_payload(), now=now)
    assert mgr.current_bundle_version == 2

    # Rollback rejected (v1 < v2).
    with pytest.raises(BundleRollbackError):
        mgr.verify_and_activate(r1.to_payload(), now=now)

    # Extra file rejected without mutating active bundle.
    extra = dict(r2.files)
    extra["rogue.md"] = b"evil"
    with pytest.raises(BundleIntegrityError, match="extra"):
        mgr.verify_and_activate(r2.to_payload().model_copy(update={"files": extra}), now=now)
    assert mgr.current_bundle_version == 2

    # Tampered file rejected.
    tampered = dict(r2.files)
    tampered["SOUL.md"] = tampered["SOUL.md"] + b"\nevil"
    with pytest.raises(BundleIntegrityError):
        mgr.verify_and_activate(r2.to_payload().model_copy(update={"files": tampered}), now=now)

    # Expired timestamp degrades cleanly to read_only_offline and blocks writes/LLM/escalations.
    expired_ts = pub.resign_timestamp(
        2,
        issued_at=now - timedelta(hours=72),
        expires_at=now - timedelta(hours=1),
    )
    with pytest.raises(BundleExpiredError):
        mgr.verify_and_activate(
            r2.to_payload().model_copy(update={"timestamp": expired_ts}),
            now=now,
        )
    assert mgr.offline_mode == OfflineMode.READ_ONLY_OFFLINE
    with pytest.raises(OfflineReadOnlyError):
        mgr.assert_online_for_action("mutation")

    # Verify HTTP daemon enforces offline read-only: cached reads work, LLM/actions/escalations blocked!
    ks = InMemoryKeyStore()
    vm = UserVaultManager(tmp_path / "offline_vault", ks, enable_tmutil=False)
    authorizer = _FakeActionAuthorizer()
    bridge = _FakeEscalationBridge()
    app = create_daemon_app(
        DaemonServices(
            bundle_manager=mgr,
            vault_manager=vm,
            identity_provider=_FakeIdentityProvider(ks),
            action_authorizer=authorizer,
            escalation_bridge=bridge,
            ipc_token=TEST_IPC_TOKEN,
        )
    )
    client = TestClient(app, base_url=BASE_URL)
    headers = {"Authorization": f"Bearer {TEST_IPC_TOKEN}"}

    assert client.post("/api/v1/auth/login", headers=headers, json={"persona_hint": "alex"}).status_code == 200
    vault = vm.get_active_vault()
    rec = WorkfrontRecord(
        record_id="TASK-OFFLINE-1",
        dataset_id="workfront_tasks",
        entity_type=WorkfrontEntityType.TASK,
        principal_id=vault.opaque_principal_id,
        name="Cached Offline Task",
        status="CUR",
        last_update_date=now,
        projected_hash=hashlib.sha256(b"offline-task").hexdigest(),
    )
    await vault.db.upsert_record(rec, session_generation=vault.session_generation)
    vault.fts.upsert_record(rec)

    # Cached read succeeds with read_only_offline=True!
    read_resp = client.get("/api/v1/datasets/workfront_tasks/records?q=Cached", headers=headers)
    assert read_resp.status_code == 200
    assert read_resp.json()["read_only_offline"] is True
    assert read_resp.json()["count"] == 1

    # Status reports read_only_offline (tray compatibility).
    st = client.get("/api/v1/status", headers=headers).json()
    assert st["state"] == "read_only_offline"
    assert st["read_only_offline"] is True

    # Chat turn, action approval, escalation approval, and sync trigger are ALL blocked (503)!
    assert (
        client.post(
            "/api/v1/threads/t1/messages",
            headers=headers,
            json={"text": "hello"},
        ).status_code
        == 503
    )
    assert (
        client.post(
            "/api/v1/actions/int-1/decide",
            headers=headers,
            json={
                "csprng_nonce": "n" * 32,
                "params_sha256": "0" * 64,
                "approved": True,
            },
        ).status_code
        == 503
    )
    assert (
        client.post(
            "/api/v1/escalations/env-1/decide",
            headers=headers,
            json={
                "csprng_nonce": "n" * 32,
                "payload_sha256": "0" * 64,
                "approved": True,
            },
        ).status_code
        == 503
    )
    assert client.post("/api/v1/sync/trigger", headers=headers).status_code == 503
    assert authorizer.executions == 0
    assert bridge.approved_count == 0
    await vm.lock()


# ---------------------------------------------------------------------------
# SSEBus: Last-Event-ID Replay, Bounded Drop/Resync & Generation Invalidation
# ---------------------------------------------------------------------------


async def test_sse_bus_replay_slow_consumer_and_generation_invalidation() -> None:
    bus = SSEBus(max_queue_size=3, ring_buffer_size=10)

    e1 = bus.publish("alert.created", {"n": 1}, principal_id="alex", session_generation=1)
    bus.publish("alert.created", {"n": 2}, principal_id="alex", session_generation=1)
    bus.publish("alert.created", {"n": 3}, principal_id="alex", session_generation=1)

    # Last-Event-ID replay returns only events after e1.id.
    sub = bus.subscribe(principal_id="alex", session_generation=1, last_event_id=str(e1.id))
    replayed = [await sub.get(), await sub.get()]
    assert [e.data["n"] for e in replayed if e is not None] == [2, 3]

    # Slow consumer overflow NEVER blocks publisher and emits stream.resync marker.
    for i in range(4, 10):
        bus.publish("message.delta", {"n": i}, principal_id="alex", session_generation=1)
    assert sub.dropped_count > 0
    first_after_overflow = await sub.get()
    assert first_after_overflow is not None
    assert first_after_overflow.event_type == "stream.resync"

    # Account switch invalidates generation 1 subscribers & purges old replay events.
    closed_count = bus.invalidate_generation(2)
    assert closed_count == 1
    priya_sub = bus.subscribe(principal_id="priya", session_generation=2, last_event_id="0")
    bus.publish("alert.created", {"n": 99}, principal_id="priya", session_generation=2)
    nxt = await asyncio.wait_for(priya_sub.get(), timeout=1.0)
    assert nxt is not None and nxt.data["n"] == 99
    bus.unsubscribe(priya_sub)


def test_sse_http_stream_replay_and_query_token_rejected(tmp_path: Path) -> None:
    ks = InMemoryKeyStore()
    bus = SSEBus()
    vm = UserVaultManager(tmp_path / "sse_vault", ks, enable_tmutil=False)
    app = create_daemon_app(
        DaemonServices(
            vault_manager=vm,
            sse_bus=bus,
            identity_provider=_FakeIdentityProvider(ks),
            ipc_token=TEST_IPC_TOKEN,
        )
    )
    client = TestClient(app, base_url=BASE_URL)
    headers = {"Authorization": f"Bearer {TEST_IPC_TOKEN}"}

    login = client.post("/api/v1/auth/login", headers=headers, json={"persona_hint": "alex"})
    assert login.status_code == 200
    pid = login.json()["principal_id"]
    gen = login.json()["session_generation"]

    # Query token rejected on SSE endpoint.
    assert client.get(f"/api/v1/events/stream?token={TEST_IPC_TOKEN}").status_code == 401

    e1 = bus.publish("alert.created", {"idx": 1}, principal_id=pid, session_generation=gen)
    bus.publish("alert.created", {"idx": 2}, principal_id=pid, session_generation=gen)

    with client.stream(
        "GET",
        "/api/v1/events/stream?max_events=1",
        headers={**headers, "Last-Event-ID": str(e1.id)},
    ) as resp:
        assert resp.status_code == 200
        body = "".join(resp.iter_text())
        assert "event: alert.created" in body
        assert '"idx":2' in body


# ---------------------------------------------------------------------------
# Single-Instance Lockfile, UDS Cleanup, Sleep/Wake Coalescing & CLI
# ---------------------------------------------------------------------------


async def test_lifecycle_lockfile_uds_and_sleep_wake_coalescing(tmp_path: Path) -> None:
    lock_path = tmp_path / "run" / "daemon.lock"
    lock1 = SingleInstanceLock(lock_path)
    lock2 = SingleInstanceLock(lock_path)

    lock1.acquire()
    with pytest.raises(DuplicateDaemonError):
        lock2.acquire()
    lock1.release()
    lock2.acquire()
    lock2.release()

    sock_path = prepare_uds_socket_path(tmp_path / "run" / "daemon.sock")
    assert sock_path.parent.exists()
    cleanup_uds_socket(sock_path)

    observer = SleepWakeObserver(
        sleep_threshold_seconds=30.0,
        coalesce_window_seconds=5.0,
        initial_wall=100.0,
        initial_mono=0.0,
    )
    assert observer.check_clock_jump(wall_now=200.0, mono_now=1.0) is True
    calls = 0

    async def _on_wake() -> None:
        nonlocal calls
        calls += 1

    observer.register_callback(_on_wake)
    assert await observer.notify_wake() is True
    assert await observer.notify_wake() is False  # Coalesced!
    assert calls == 1


def test_panopockets_cli_help_and_service_dry_run() -> None:
    runner = CliRunner()
    res = runner.invoke(cli_app, ["--help"])
    assert res.exit_code == 0
    for cmd in ("daemon", "status", "chat", "sync", "service"):
        assert cmd in res.output

    svc_res = runner.invoke(cli_app, ["service", "install", "--dry-run"])
    assert svc_res.exit_code == 0
    assert "Would install" in svc_res.output


async def test_bundle_unreachable_fails_closed_and_fallback_generation_monotonic(
    tmp_path: Path,
) -> None:
    store = TUFKeyStore.initialize(tenant_id="acme-synth", environment=Environment.SANDBOX)
    pinned = store.current_root_meta()
    unreachable = StaticControlPlaneProvider(payload=None)
    mgr = BundleManager(
        trusted_root=pinned,
        current_daemon_version="0.1.0",
        expected_tenant_id="acme-synth",
        expected_environment=Environment.SANDBOX,
        provider=unreachable,
    )
    assert await mgr.refresh_from_provider() is None
    assert mgr.offline_mode == OfflineMode.READ_ONLY_OFFLINE
    with pytest.raises(OfflineReadOnlyError):
        mgr.assert_online_for_action("chat_turn")

    # Repeated login/switch without vault_manager yields strictly monotonic session_generation.
    ks = InMemoryKeyStore()
    app = create_daemon_app(
        DaemonServices(
            vault_manager=None,
            identity_provider=_FakeIdentityProvider(ks),
            ipc_token=TEST_IPC_TOKEN,
        )
    )
    client = TestClient(app, base_url=BASE_URL)
    headers = {"Authorization": f"Bearer {TEST_IPC_TOKEN}"}
    g1 = client.post("/api/v1/auth/login", headers=headers, json={"persona_hint": "alex"}).json()[
        "session_generation"
    ]
    g2 = client.post("/api/v1/auth/switch", headers=headers, json={"persona_hint": "priya"}).json()[
        "session_generation"
    ]
    g3 = client.post("/api/v1/auth/logout", headers=headers).json()["session_generation"]
    assert g1 < g2 < g3


async def test_select_local_runtime_policies() -> None:
    from panopockets.daemon.app import select_local_runtime

    rt_copilot = select_local_runtime(
        {"local_runtime": {"provider": "copilot_empty"}},
        environment=Environment.SANDBOX,
    )
    assert rt_copilot.provider_name in {"copilot_empty", "sandbox_fake"}

    rt_gw = select_local_runtime(
        {"local_runtime": {"provider": "corporate_gateway"}},
        environment=Environment.PROD,
        gateway_endpoint_url="https://llm-gw.corp.example/v1/chat/completions",
        gateway_allowed_hosts=("llm-gw.corp.example",),
    )
    assert rt_gw.provider_name == "corporate_gateway"

    with pytest.raises(ValueError, match="sandbox_fake"):
        select_local_runtime(
            {"local_runtime": {"provider": "sandbox_fake"}},
            environment=Environment.PROD,
        )


async def test_full_stack_wired_daemon_end_to_end(tmp_path: Path) -> None:
    import base64
    import sys

    import httpx

    from panopockets.daemon.agent.deepagent_bridge import HttpMainDeepAgentProvider
    from panopockets.daemon.agent.runtime_sandbox import SandboxFakeRuntime
    from panopockets.daemon.app import build_full_daemon_app
    from panopockets.daemon.connectors.automation_auth import HttpAutomationAuthProvider
    from panopockets.daemon.connectors.file_broker import LocalFileBroker
    from panopockets.daemon.connectors.workiq_proxy import WorkIQMCPPolicyProxy
    from panopockets.daemon.sync.tiered_poller import HttpWorkfrontSyncProvider
    from panopockets.sandbox.mock_automation_auth import (
        MockAutomationAuthBroker,
        SandboxIdentityProvider,
        create_automation_auth_app,
    )
    from panopockets.sandbox.mock_deepagent_server import create_deepagent_app
    from panopockets.sandbox.mock_workfront_api import create_workfront_app

    ks = InMemoryKeyStore()
    salt = ks.get_or_create_install_salt("panopockets-vault")
    vm = UserVaultManager(tmp_path / "e2e_vault", ks, enable_tmutil=False)
    bm, _, _, _ = _build_bundle_manager(tmp_path)

    broker = MockAutomationAuthBroker(install_salt=salt)
    auth_app = create_automation_auth_app(broker)
    wf_app = create_workfront_app(auth_broker=broker)
    da_app = create_deepagent_app()

    auth_provider = HttpAutomationAuthProvider(
        token_endpoint="http://127.0.0.1:8791/oauth/token",
        revoke_endpoint="http://127.0.0.1:8791/oauth/revoke",
        allowed_hosts=("127.0.0.1",),
        transport=httpx.ASGITransport(app=auth_app),
    )
    wf_client = httpx.AsyncClient(
        transport=httpx.ASGITransport(app=wf_app),
        base_url="http://127.0.0.1:8792",
    )
    sync_provider = HttpWorkfrontSyncProvider(wf_client, base_url="http://127.0.0.1:8792")
    da_provider = HttpMainDeepAgentProvider(
        endpoint_url="http://127.0.0.1:8793",
        transport=httpx.ASGITransport(app=da_app),
    )
    workiq = WorkIQMCPPolicyProxy(
        command=sys.executable,
        args=("-m", "panopockets.sandbox.mock_workiq_mcp"),
    )
    file_broker = LocalFileBroker()
    bus = SSEBus()

    daemon_app = build_full_daemon_app(
        bundle_manager=bm,
        vault_manager=vm,
        identity_provider=SandboxIdentityProvider(install_salt=salt),
        automation_auth=auth_provider,
        sync_provider=sync_provider,
        deepagent_provider=da_provider,
        workiq_provider=workiq,
        file_broker=file_broker,
        local_runtime=SandboxFakeRuntime(),
        sse_bus=bus,
        ipc_token=TEST_IPC_TOKEN,
        environment=Environment.SANDBOX,
        sync_http_client=wf_client,
    )

    headers = {"Authorization": f"Bearer {TEST_IPC_TOKEN}"}
    await workiq.start()
    try:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=daemon_app),
            base_url=BASE_URL,
            headers=headers,
        ) as client:
            # 1. Login (alex.rivera)
            login = await client.post("/api/v1/auth/login", json={"persona_hint": "alex.rivera"})
            assert login.status_code == 200
            gen = login.json()["session_generation"]
            assert gen == 1

            # 2. Trigger real Workfront tiered sync across signed bundle skills
            sync_resp = await client.post("/api/v1/sync/trigger")
            assert sync_resp.status_code == 200
            assert sync_resp.json()["result"]["synced_datasets"] == 5

            # Cached encrypted records readable
            recs = await client.get("/api/v1/datasets/workfront_tasks/records")
            assert recs.status_code == 200
            assert recs.json()["count"] >= 1

            # Alerts endpoint responds cleanly
            alerts = await client.get("/api/v1/alerts?unread=true")
            assert alerts.status_code == 200
            assert "alerts" in alerts.json()

            # 3. Upload untrusted attachment
            att = await client.post(
                "/api/v1/attachments",
                json={
                    "thread_id": "thr-e2e",
                    "filename": "notes.txt",
                    "content_b64": base64.b64encode(b"Budget variance context").decode("ascii"),
                    "mime_type": "text/plain",
                },
            )
            assert att.status_code == 200
            att_id = att.json()["attachment"]["attachment_id"]
            assert att.json()["attachment"]["trusted"] is False
            assert att.json()["attachment"]["source"] == "local_file"

            # 4. Verify live orchestrator is bound to the active vault's FTS5, VFS & EncryptedSqliteSaver
            active_vault = vm.get_active_vault()
            orch_adapter = daemon_app.state.services.orchestrator
            bound_orch = orch_adapter.active_orchestrator
            assert bound_orch is not None
            assert bound_orch._fts is active_vault.fts
            assert bound_orch._vfs is active_vault.vfs
            assert bound_orch._checkpointer is active_vault.checkpointer
            assert active_vault.fts.count() >= 1
            assert active_vault.vfs.ls("/datasets") != []

            # Chat turn querying Workfront A2UI + Work IQ + attachment + escalation nomination
            chat = await client.post(
                "/api/v1/threads/thr-e2e/messages",
                json={
                    "text": "Show my tasks, check my email via workiq, and escalate to deepagent for analysis",
                    "attachment_ids": [att_id],
                },
            )
            assert chat.status_code == 200
            reply = chat.json()["message"]
            assert reply["tainted"] is True
            assert len(reply["a2ui_surfaces"]) >= 1
            envelope = reply["pending_escalation_envelope"]
            assert envelope is not None
            assert envelope["has_tainted_input"] is True

            # Verify encrypted checkpoint was persisted inside the active vault's SQLite DB
            cp_rows = active_vault.db.fetch_checkpoint_rows_sync(thread_id="thr-e2e")
            assert len(cp_rows) >= 1

            # 5. Tampered nonce rejected (400)
            bad_esc = await client.post(
                f"/api/v1/escalations/{envelope['envelope_id']}/decide",
                json={
                    "csprng_nonce": "f" * 64,
                    "payload_sha256": envelope["payload_sha256"],
                    "approved": True,
                },
            )
            assert bad_esc.status_code == 400

            # 6. Valid consent approval launches detached Main DeepAgent run
            ok_esc = await client.post(
                f"/api/v1/escalations/{envelope['envelope_id']}/decide",
                json={
                    "csprng_nonce": envelope["csprng_nonce"],
                    "payload_sha256": envelope["payload_sha256"],
                    "approved": True,
                },
            )
            assert ok_esc.status_code == 200
            assert ok_esc.json()["result"]["approved"] is True
            assert ok_esc.json()["result"]["run_id"]

            # 7. Logout unbinds orchestrator, wipes vault, bumps generation, and blocks syncs (423)
            logout = await client.post("/api/v1/auth/logout")
            assert logout.status_code == 200
            assert logout.json()["session_generation"] > gen
            assert orch_adapter.active_orchestrator is None
            assert (await client.post("/api/v1/sync/trigger")).status_code == 423
    finally:
        await workiq.stop()
        file_broker.wipe_and_close()
        await wf_client.aclose()
        if vm.is_unlocked:
            await vm.lock()
