"""Regression tests for review fixes: cross-account isolation, lifecycle races,
auto-polling, trusted remote control-plane refresh/lease, Work IQ sandbox wiring,
sandbox identity salt-independence, logout/re-login, and CLI/desktop integration.
"""

from __future__ import annotations

import asyncio
import json
import os
import sys
from pathlib import Path
from typing import Any

import httpx
import pytest
from typer.testing import CliRunner

from desktop.tray import DaemonIPCClient, HeadlessTrayBackend, TrayAppController
from panopockets.cli import app as cli_app
from panopockets.common.models import Environment, OfflineMode
from panopockets.control_plane.server import create_control_plane_app
from panopockets.control_plane.tuf_signer import TUFKeyStore, TUFLitePublisher
from panopockets.daemon.agent.deepagent_bridge import HttpMainDeepAgentProvider
from panopockets.daemon.agent.runtime_sandbox import SandboxFakeRuntime
from panopockets.daemon.app import (
    build_full_daemon_app,
    build_sandbox_app_from_env,
)
from panopockets.daemon.bundle_manager import (
    BundleManager,
    HttpControlPlaneProvider,
    StaticControlPlaneProvider,
    load_pinned_root_meta,
)
from panopockets.daemon.connectors.automation_auth import HttpAutomationAuthProvider
from panopockets.daemon.connectors.file_broker import LocalFileBroker
from panopockets.daemon.connectors.workiq_proxy import WorkIQMCPPolicyProxy
from panopockets.daemon.events.sse_bus import SSEBus
from panopockets.daemon.lifecycle import DaemonLifecycle
from panopockets.daemon.storage import InMemoryKeyStore, UserVaultManager
from panopockets.daemon.sync.tiered_poller import HttpWorkfrontSyncProvider
from panopockets.sandbox.mock_automation_auth import (
    MockAutomationAuthBroker,
    SandboxIdentityProvider,
    create_automation_auth_app,
)
from panopockets.sandbox.mock_deepagent_server import create_deepagent_app
from panopockets.sandbox.mock_workfront_api import create_workfront_app
from panopockets.sandbox.synthetic_data import (
    DEFAULT_INSTALL_SALT,
    PERSONA_ALEX,
    PERSONA_PRIYA,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
BUNDLE_DIR = REPO_ROOT / "control_plane_bundle"
TEST_IPC_TOKEN = "b" * 64
BASE_URL = "http://127.0.0.1:8765"
AUTH_HEADERS = {"Authorization": f"Bearer {TEST_IPC_TOKEN}"}


def _build_wired_sandbox_stack(
    tmp_path: Path,
    *,
    daemon_install_salt: bytes | None = None,
    broker_install_salt: bytes = DEFAULT_INSTALL_SALT,
    with_workiq: bool = False,
    auto_poll_enabled: bool = False,
    poll_tick_interval_seconds: float = 0.1,
    cp_refresh_interval_seconds: float = 60.0,
    remote_cp_app: Any | None = None,
    pinned_root_path: Path | None = None,
) -> dict[str, Any]:
    ks = InMemoryKeyStore()
    if daemon_install_salt is not None:
        ks._install_salts["panopockets-vault"] = bytearray(daemon_install_salt)
    salt = ks.get_or_create_install_salt("panopockets-vault")
    vm = UserVaultManager(tmp_path / "vault", ks, enable_tmutil=False)

    if remote_cp_app is not None:
        assert pinned_root_path is not None
        pinned_root = load_pinned_root_meta(pinned_root_path)
        cp_provider = HttpControlPlaneProvider(
            "http://127.0.0.1:8780",
            transport=httpx.ASGITransport(app=remote_cp_app),
        )
        bm = BundleManager(
            trusted_root=pinned_root,
            current_daemon_version="0.1.0",
            expected_tenant_id=pinned_root.tenant_id,
            expected_environment=pinned_root.environment,
            provider=cp_provider,
            state_path=tmp_path / "bundle_state.json",
        )
    else:
        tuf_ks = TUFKeyStore.initialize(tenant_id="acme-synth", environment=Environment.SANDBOX)
        pinned_root = tuf_ks.current_root_meta()
        pub = TUFLitePublisher(tuf_ks)
        rel = pub.publish_directory(BUNDLE_DIR, bundle_version=1)
        bm = BundleManager(
            trusted_root=pinned_root,
            current_daemon_version="0.1.0",
            expected_tenant_id="acme-synth",
            expected_environment=Environment.SANDBOX,
            provider=StaticControlPlaneProvider(rel.to_payload()),
            state_path=tmp_path / "bundle_state.json",
        )
        bm.verify_and_activate(rel.to_payload())

    broker = MockAutomationAuthBroker(install_salt=broker_install_salt)
    auth_app = create_automation_auth_app(broker)
    wf_app = create_workfront_app(auth_broker=broker)
    da_app = create_deepagent_app()

    auth_provider = HttpAutomationAuthProvider(
        token_endpoint="http://127.0.0.1:8791/oauth/token",
        revoke_endpoint="http://127.0.0.1:8791/oauth/revoke",
        introspect_endpoint="http://127.0.0.1:8791/oauth/introspect",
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
    workiq = (
        WorkIQMCPPolicyProxy(
            command=sys.executable,
            args=("-m", "panopockets.sandbox.mock_workiq_mcp"),
        )
        if with_workiq
        else None
    )
    lifecycle = DaemonLifecycle(lock_path=tmp_path / "run" / "daemon.lock")
    bus = SSEBus()

    daemon_app = build_full_daemon_app(
        bundle_manager=bm,
        vault_manager=vm,
        identity_provider=SandboxIdentityProvider(install_salt=salt),
        automation_auth=auth_provider,
        sync_provider=sync_provider,
        deepagent_provider=da_provider,
        workiq_provider=workiq,
        file_broker=LocalFileBroker(),
        local_runtime=SandboxFakeRuntime(),
        lifecycle=lifecycle,
        sse_bus=bus,
        ipc_token=TEST_IPC_TOKEN,
        environment=Environment.SANDBOX,
        sync_http_client=wf_client,
        auto_poll_enabled=auto_poll_enabled,
        poll_tick_interval_seconds=poll_tick_interval_seconds,
        control_plane_refresh_interval_seconds=cp_refresh_interval_seconds,
    )
    return {
        "app": daemon_app,
        "broker": broker,
        "auth_app": auth_app,
        "wf_app": wf_app,
        "vault_manager": vm,
        "bundle_manager": bm,
        "lifecycle": lifecycle,
        "sse_bus": bus,
        "workiq": workiq,
        "auth_provider": auth_provider,
        "wf_client": wf_client,
    }


def _surface_contains_text(surfaces: list[dict[str, Any]], needle: str) -> bool:
    return needle in json.dumps(surfaces)


# ---------------------------------------------------------------------------
# 1. Cross-Account Cached Records on Repeated Login (Alex sync -> Priya login)
# ---------------------------------------------------------------------------


async def test_repeated_login_alex_sync_then_priya_login_zero_cross_account_records(
    tmp_path: Path,
) -> None:
    # Deliberately use a DIFFERENT random install_salt on the daemon vs broker!
    stack = _build_wired_sandbox_stack(
        tmp_path,
        daemon_install_salt=os.urandom(32),
        broker_install_salt=DEFAULT_INSTALL_SALT,
    )
    daemon_app = stack["app"]

    async with (
        daemon_app.router.lifespan_context(daemon_app),
        httpx.AsyncClient(
            transport=httpx.ASGITransport(app=daemon_app),
            base_url=BASE_URL,
            headers=AUTH_HEADERS,
        ) as client,
    ):
        # 1. Alex logs in, syncs Workfront, creates a thread, uploads attachment, chats.
        r_alex = await client.post("/api/v1/auth/login", json={"persona_hint": PERSONA_ALEX})
        assert r_alex.status_code == 200
        alex_gen = r_alex.json()["session_generation"]

        r_sync_alex = await client.post("/api/v1/sync/trigger")
        assert r_sync_alex.status_code == 200
        assert r_sync_alex.json()["result"]["synced_datasets"] == 5

        alex_projs = (await client.get("/api/v1/datasets/workfront_projects/records")).json()
        alex_proj_ids = {r["record_id"] for r in alex_projs["records"]}
        assert "PRJ-003" in alex_proj_ids  # Alex-only
        assert "PRJ-010" not in alex_proj_ids  # Priya-only must not leak to Alex!

        # Heartbeat rules from HEARTBEAT.md produced real alerts for Alex.
        alex_alerts = (await client.get("/api/v1/alerts?unread=true")).json()["alerts"]
        assert len(alex_alerts) >= 1
        alex_alert_id = alex_alerts[0]["alert_id"]

        thr = (await client.post("/api/v1/threads", json={"title": "Alex Secret Thread"})).json()["thread"]
        alex_chat = await client.post(
            f"/api/v1/threads/{thr['thread_id']}/messages",
            json={"text": "Show my Workfront projects"},
        )
        assert alex_chat.status_code == 200
        assert _surface_contains_text(alex_chat.json()["message"]["a2ui_surfaces"], "PRJ-003")

        # 2. Directly call /api/v1/auth/login as Priya WITHOUT logging out or switching!
        r_priya = await client.post("/api/v1/auth/login", json={"persona_hint": PERSONA_PRIYA})
        assert r_priya.status_code == 200
        assert r_priya.json()["session_generation"] > alex_gen

        # Immediately BEFORE Priya syncs: zero Alex records, zero Alex threads, zero Alex alerts!
        priya_projs_before = (await client.get("/api/v1/datasets/workfront_projects/records")).json()
        assert priya_projs_before["count"] == 0

        priya_threads = (await client.get("/api/v1/threads")).json()["threads"]
        assert priya_threads == []

        priya_alerts_before = (await client.get("/api/v1/alerts")).json()["alerts"]
        assert priya_alerts_before == []
        assert (await client.post(f"/api/v1/alerts/{alex_alert_id}/acknowledge")).status_code == 404

        # Chat turn as Priya BEFORE Priya syncs MUST NOT render Alex's cached A2UI records!
        priya_chat_before = await client.post(
            "/api/v1/threads/thr-priya-1/messages",
            json={"text": "Show my Workfront projects"},
        )
        assert priya_chat_before.status_code == 200
        surfaces_before = priya_chat_before.json()["message"]["a2ui_surfaces"]
        assert not _surface_contains_text(surfaces_before, "PRJ-003")
        assert not _surface_contains_text(surfaces_before, "Zero-Trust Endpoint Wave 2")

        # 3. Now Priya syncs and sees ONLY Priya's Workfront projects.
        r_sync_priya = await client.post("/api/v1/sync/trigger")
        assert r_sync_priya.status_code == 200
        priya_projs_after = (await client.get("/api/v1/datasets/workfront_projects/records")).json()
        priya_proj_ids = {r["record_id"] for r in priya_projs_after["records"]}
        assert "PRJ-010" in priya_proj_ids
        assert "PRJ-003" not in priya_proj_ids

        priya_chat_after = await client.post(
            "/api/v1/threads/thr-priya-1/messages",
            json={"text": "Show my Workfront projects"},
        )
        assert priya_chat_after.status_code == 200
        surfaces_after = priya_chat_after.json()["message"]["a2ui_surfaces"]
        assert _surface_contains_text(surfaces_after, "PRJ-010")
        assert not _surface_contains_text(surfaces_after, "PRJ-003")

        # 4. Re-login as Alex later works cleanly and hydrates Alex's own vault records.
        r_alex2 = await client.post("/api/v1/auth/login", json={"persona_hint": PERSONA_ALEX})
        assert r_alex2.status_code == 200
        alex_chat2 = await client.post(
            "/api/v1/threads/thr-alex-2/messages",
            json={"text": "Show my Workfront projects"},
        )
        assert alex_chat2.status_code == 200
        assert _surface_contains_text(alex_chat2.json()["message"]["a2ui_surfaces"], "PRJ-003")
        assert not _surface_contains_text(alex_chat2.json()["message"]["a2ui_surfaces"], "PRJ-010")


# ---------------------------------------------------------------------------
# 2. Lifecycle Races (Concurrent Login, Switch, Lock, Logout, Sync & Reads)
# ---------------------------------------------------------------------------


async def test_lifecycle_races_concurrent_transitions_and_midflight_sync(tmp_path: Path) -> None:
    stack = _build_wired_sandbox_stack(tmp_path, daemon_install_salt=os.urandom(32))
    daemon_app = stack["app"]
    vm: UserVaultManager = stack["vault_manager"]

    async with (
        daemon_app.router.lifespan_context(daemon_app),
        httpx.AsyncClient(
            transport=httpx.ASGITransport(app=daemon_app),
            base_url=BASE_URL,
            headers=AUTH_HEADERS,
        ) as client,
    ):
        assert (await client.post("/api/v1/auth/login", json={"persona_hint": PERSONA_ALEX})).status_code == 200

        # Fire concurrent sync, lock, login(Priya), switch(Alex), read, and logout.
        responses = await asyncio.gather(
            client.post("/api/v1/sync/trigger"),
            client.post("/api/v1/auth/lock"),
            client.post("/api/v1/auth/login", json={"persona_hint": PERSONA_PRIYA}),
            client.get("/api/v1/datasets/workfront_tasks/records"),
            client.post("/api/v1/auth/switch", json={"persona_hint": PERSONA_ALEX}),
            client.post("/api/v1/sync/trigger"),
            client.post("/api/v1/auth/switch", json={"persona_hint": PERSONA_PRIYA}),
            client.get("/api/v1/alerts"),
            client.get("/api/v1/status"),
        )
        for resp in responses:
            assert resp.status_code in {200, 409, 423}, f"Unexpected HTTP {resp.status_code}: {resp.text}"

        # Lock vault -> alerts must return [] (zero leak when locked) and sync returns 423.
        lock_resp = await client.post("/api/v1/auth/lock")
        assert lock_resp.status_code == 200
        assert not vm.is_unlocked
        assert (await client.get("/api/v1/alerts")).json()["alerts"] == []
        assert (await client.post("/api/v1/sync/trigger")).status_code == 423

        # Invalid persona_hint on switch returns 400 and does NOT corrupt active session.
        assert (await client.post("/api/v1/auth/login", json={"persona_hint": PERSONA_ALEX})).status_code == 200
        bad_switch = await client.post("/api/v1/auth/switch", json={"persona_hint": "nobody.unknown"})
        assert bad_switch.status_code == 400
        st = (await client.get("/api/v1/status")).json()
        assert st["state"] == "online"
        assert st["session"]["principal_label"] == "Alex Rivera"


# ---------------------------------------------------------------------------
# 3. Sandbox Identity Salt Mismatch, Fail-Closed ACL & Logout -> Re-Login
# ---------------------------------------------------------------------------


async def test_sandbox_identity_mismatch_fail_closed_and_logout_relogin(tmp_path: Path) -> None:
    broker = MockAutomationAuthBroker(install_salt=DEFAULT_INSTALL_SALT)
    auth_app = create_automation_auth_app(broker)
    wf_app = create_workfront_app(auth_broker=broker)

    # Daemon uses a brand-new random install_salt != DEFAULT_INSTALL_SALT.
    random_salt = os.urandom(32)
    assert random_salt != DEFAULT_INSTALL_SALT
    idp = SandboxIdentityProvider(install_salt=random_salt)
    alex = await idp.authenticate(persona_hint=PERSONA_ALEX)
    priya = await idp.authenticate(persona_hint=PERSONA_PRIYA)
    assert alex.opaque_id != broker.principals[PERSONA_ALEX].opaque_id

    auth_provider = HttpAutomationAuthProvider(
        token_endpoint="http://127.0.0.1:8791/oauth/token",
        revoke_endpoint="http://127.0.0.1:8791/oauth/revoke",
        introspect_endpoint="http://127.0.0.1:8791/oauth/introspect",
        allowed_hosts=("127.0.0.1",),
        transport=httpx.ASGITransport(app=auth_app),
    )
    try:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=wf_app),
            base_url="http://127.0.0.1:8792",
        ) as wf_client:
            alex_tok = await auth_provider.mint_delegated_token(
                alex, audience="workfront-api", scopes=("workfront:read:projects",)
            )
            priya_tok = await auth_provider.mint_delegated_token(
                priya, audience="workfront-api", scopes=("workfront:read:projects",)
            )

            alex_ids = {
                row["ID"]
                for row in (
                    await wf_client.get(
                        "/attask/api/v18.0/proj/search",
                        headers={"Authorization": f"Bearer {alex_tok.access_token}"},
                    )
                ).json()["data"]
            }
            priya_ids = {
                row["ID"]
                for row in (
                    await wf_client.get(
                        "/attask/api/v18.0/proj/search",
                        headers={"Authorization": f"Bearer {priya_tok.access_token}"},
                    )
                ).json()["data"]
            }
            assert "PRJ-003" in alex_ids and "PRJ-010" not in alex_ids
            assert "PRJ-010" in priya_ids and "PRJ-003" not in priya_ids

            # Unmapped principal fails closed with HTTP 403 on Workfront (never bypasses ACL!).
            unmapped = alex.model_copy(
                update={
                    "subject_oid": "oid-unknown-999",
                    "opaque_id": "f" * 24,
                    "email": "stranger@untrusted.example",
                }
            )
            unmapped_tok = await auth_provider.mint_delegated_token(
                unmapped, audience="workfront-api", scopes=("workfront:read:projects",)
            )
            r_unmapped = await wf_client.get(
                "/attask/api/v18.0/proj/search",
                headers={"Authorization": f"Bearer {unmapped_tok.access_token}"},
            )
            assert r_unmapped.status_code == 403

            # Normal logout (/oauth/revoke) invalidates old token BUT allows clean re-login!
            await auth_provider.revoke_principal_tokens(alex.opaque_id)
            assert await auth_provider.validate_token(alex_tok.access_token) is False
            r_revoked = await wf_client.get(
                "/attask/api/v18.0/proj/search",
                headers={"Authorization": f"Bearer {alex_tok.access_token}"},
            )
            assert r_revoked.status_code == 401

            # Re-login mints a brand-new active token for Alex.
            alex_tok2 = await auth_provider.mint_delegated_token(
                alex, audience="workfront-api", scopes=("workfront:read:projects",)
            )
            assert alex_tok2.jti != alex_tok.jti
            r_relogin = await wf_client.get(
                "/attask/api/v18.0/proj/search",
                headers={"Authorization": f"Bearer {alex_tok2.access_token}"},
            )
            assert r_relogin.status_code == 200

            # Chaos /_chaos/revoke STILL blocks future mints until /_chaos/reset.
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=auth_app),
                base_url="http://127.0.0.1:8791",
            ) as auth_http:
                await auth_http.post("/_chaos/revoke", json={"principal_id": alex.opaque_id})
                await auth_provider.evict_principal(alex.opaque_id)
                with pytest.raises(PermissionError):
                    await auth_provider.mint_delegated_token(
                        alex, audience="workfront-api", scopes=("workfront:read:projects",)
                    )
                await auth_http.post("/_chaos/reset")
    finally:
        await auth_provider.close()


# ---------------------------------------------------------------------------
# 4. Automatic Background Polling, HEARTBEAT.md Rules & Wake Recovery
# ---------------------------------------------------------------------------


async def test_automatic_polling_heartbeat_and_sleep_wake_recovery(tmp_path: Path) -> None:
    stack = _build_wired_sandbox_stack(
        tmp_path,
        daemon_install_salt=os.urandom(32),
        auto_poll_enabled=True,
        poll_tick_interval_seconds=0.08,
    )
    daemon_app = stack["app"]
    lifecycle: DaemonLifecycle = stack["lifecycle"]

    async with (
        daemon_app.router.lifespan_context(daemon_app),
        httpx.AsyncClient(
            transport=httpx.ASGITransport(app=daemon_app),
            base_url=BASE_URL,
            headers=AUTH_HEADERS,
        ) as client,
    ):
        # Login ONLY — do NOT call /api/v1/sync/trigger!
        assert (await client.post("/api/v1/auth/login", json={"persona_hint": PERSONA_ALEX})).status_code == 200

        # Wait up to 3s for automatic background poller to sync all 5 datasets & fire alerts.
        synced = False
        for _ in range(60):
            st = (await client.get("/api/v1/status")).json()
            datasets = st.get("sync", {}).get("datasets", {})
            all_synced = len(datasets) == 5 and all(
                ds.get("last_verified_sync_at") is not None for ds in datasets.values()
            )
            if all_synced and st.get("unread_alerts", 0) >= 1:
                synced = True
                break
            await asyncio.sleep(0.05)
        assert synced is True

        tasks = (await client.get("/api/v1/datasets/workfront_tasks/records")).json()
        assert tasks["count"] >= 1
        alerts = (await client.get("/api/v1/alerts?unread=true")).json()
        assert alerts["count"] >= 1

        # Simulate wake recovery callback cleanly.
        ran = await lifecycle.sleep_wake.notify_wake(force=True)
        assert ran is True


# ---------------------------------------------------------------------------
# 5. Trusted Remote Control-Plane Refresh, Lease Expiry & Key Rotation
# ---------------------------------------------------------------------------


async def test_trusted_remote_control_plane_refresh_lease_and_unpinned_block(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # A. build_sandbox_app_from_env MUST refuse remote CP URL without PANOPOCKETS_PINNED_ROOT!
    monkeypatch.setenv("PANOPOCKETS_VAULT_DIR", str(tmp_path / "env_vault"))
    monkeypatch.setenv("PANOPOCKETS_KEYSTORE", "memory")
    monkeypatch.setenv("PANOPOCKETS_CONTROL_PLANE_URL", "http://127.0.0.1:8780")
    monkeypatch.delenv("PANOPOCKETS_PINNED_ROOT", raising=False)
    with pytest.raises(RuntimeError, match="PANOPOCKETS_PINNED_ROOT"):
        build_sandbox_app_from_env(ipc_token=TEST_IPC_TOKEN)

    # B. Initialize real TUF-Lite keys & remote Control Plane server.
    cp_keys_dir = tmp_path / "cp_keys"
    cp_ks = TUFKeyStore.initialize(tenant_id="acme-synth", environment=Environment.SANDBOX)
    cp_ks.save_to_dir(cp_keys_dir)
    publisher = TUFLitePublisher(cp_ks)
    cp_app = create_control_plane_app(
        publisher,
        initial_bundle_dir=BUNDLE_DIR,
        enable_fault_injection=True,
    )

    stack = _build_wired_sandbox_stack(
        tmp_path / "cp_daemon",
        remote_cp_app=cp_app,
        pinned_root_path=cp_keys_dir / "root.json",
        auto_poll_enabled=False,
        cp_refresh_interval_seconds=0.08,
    )
    daemon_app = stack["app"]
    bm: BundleManager = stack["bundle_manager"]
    sse_bus: SSEBus = stack["sse_bus"]

    # Before lifespan startup refresh, no bundle is active -> fails closed.
    assert bm.active_bundle is None
    assert bm.check_offline_lease() == OfflineMode.READ_ONLY_OFFLINE

    async with (
        daemon_app.router.lifespan_context(daemon_app),
        httpx.AsyncClient(
            transport=httpx.ASGITransport(app=daemon_app),
            base_url=BASE_URL,
            headers=AUTH_HEADERS,
        ) as client,
        httpx.AsyncClient(
            transport=httpx.ASGITransport(app=cp_app),
            base_url="http://127.0.0.1:8780",
        ) as cp_client,
    ):
        # 1. Startup refresh fetched and cryptographically verified v1 from remote CP!
        st = (await client.get("/api/v1/status")).json()
        assert st["bundle"]["bundle_version"] == 1
        assert st["bundle"]["skill_count"] == 5
        assert st["read_only_offline"] is False

        assert (await client.post("/api/v1/auth/login", json={"persona_hint": PERSONA_ALEX})).status_code == 200
        assert (await client.post("/api/v1/sync/trigger")).status_code == 200

        # 2. Tamper fault on remote CP is rejected; active bundle stays v1 & online.
        assert (await cp_client.post("/_admin/faults/tamper-file", json={"path": "SOUL.md"})).status_code == 200
        await asyncio.sleep(0.2)
        st_tamper = (await client.get("/api/v1/status")).json()
        assert st_tamper["bundle"]["bundle_version"] == 1
        assert st_tamper["read_only_offline"] is False
        assert st_tamper["bundle"]["last_error"] is not None
        await cp_client.post("/_admin/faults/reset")

        # 3. Expire-timestamp fault degrades daemon automatically to read_only_offline & emits SSE!
        sub = sse_bus.subscribe(principal_id=None, session_generation=0)
        assert (await cp_client.post("/_admin/faults/expire-timestamp", json={"hours_ago": 48})).status_code == 200
        degraded = False
        for _ in range(40):
            st_exp = (await client.get("/api/v1/status")).json()
            if st_exp["read_only_offline"] is True:
                degraded = True
                break
            await asyncio.sleep(0.05)
        assert degraded is True
        assert st_exp["state"] == "read_only_offline"

        # Cached reads remain available; chat & sync are blocked (503).
        cached = await client.get("/api/v1/datasets/workfront_tasks/records")
        assert cached.status_code == 200 and cached.json()["count"] >= 1
        assert (await client.post("/api/v1/sync/trigger")).status_code == 503
        assert (
            await client.post("/api/v1/threads/t-off/messages", json={"text": "hello"})
        ).status_code == 503

        # Verify bundle.degraded SSE event was emitted.
        evt = await asyncio.wait_for(sub.get(), timeout=1.0)
        assert evt is not None and evt.event_type == "bundle.degraded"
        sse_bus.unsubscribe(sub)

        # 4. Rotate targets key & publish v2 on remote CP -> daemon refreshes, verifies & recovers online!
        assert (
            await cp_client.post(
                "/_admin/faults/rotate-key",
                json={"role": "targets", "revoke_old": True},
            )
        ).status_code == 200
        recovered = False
        for _ in range(40):
            st_rec = (await client.get("/api/v1/status")).json()
            if st_rec["bundle"]["bundle_version"] == 2 and not st_rec["read_only_offline"]:
                recovered = True
                break
            await asyncio.sleep(0.05)
        assert recovered is True
        assert st_rec["bundle"]["root_version"] == 2

    # C. Mismatched pinned root rejects remote CP and fails closed.
    wrong_ks = TUFKeyStore.initialize(tenant_id="acme-synth", environment=Environment.SANDBOX)
    wrong_dir = tmp_path / "wrong_keys"
    wrong_ks.save_to_dir(wrong_dir)
    bad_stack = _build_wired_sandbox_stack(
        tmp_path / "bad_cp_daemon",
        remote_cp_app=cp_app,
        pinned_root_path=wrong_dir / "root.json",
        auto_poll_enabled=False,
    )
    bad_app = bad_stack["app"]
    async with (
        bad_app.router.lifespan_context(bad_app),
        httpx.AsyncClient(
            transport=httpx.ASGITransport(app=bad_app),
            base_url=BASE_URL,
            headers=AUTH_HEADERS,
        ) as client,
    ):
        st_bad = (await client.get("/api/v1/status")).json()
        assert st_bad["read_only_offline"] is True
        assert st_bad["bundle"]["bundle_version"] is None


# ---------------------------------------------------------------------------
# 6. Default Work IQ Sandbox Wiring & Per-Persona Child Isolation
# ---------------------------------------------------------------------------


async def test_default_sandbox_workiq_wiring_and_per_persona_isolation(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Verify build_sandbox_app_from_env wires WorkIQMCPPolicyProxy by default!
    monkeypatch.setenv("PANOPOCKETS_VAULT_DIR", str(tmp_path / "wiq_env_vault"))
    monkeypatch.setenv("PANOPOCKETS_KEYSTORE", "memory")
    monkeypatch.setenv("PANOPOCKETS_BUNDLE_DIR", str(BUNDLE_DIR))
    monkeypatch.delenv("PANOPOCKETS_CONTROL_PLANE_URL", raising=False)
    monkeypatch.delenv("PANOPOCKETS_PINNED_ROOT", raising=False)
    monkeypatch.delenv("PANOPOCKETS_DISABLE_WORKIQ", raising=False)

    env_app = build_sandbox_app_from_env(ipc_token=TEST_IPC_TOKEN)
    assert env_app.state.services.workiq_provider is not None
    # Clean up unused http clients from env_app via lifespan enter/exit.
    async with env_app.router.lifespan_context(env_app):
        assert await env_app.state.services.workiq_provider.health_check() is True

    # Full per-persona Work IQ isolation across Alex -> Priya -> Logout!
    stack = _build_wired_sandbox_stack(tmp_path / "wiq_iso", with_workiq=True)
    daemon_app = stack["app"]
    workiq: WorkIQMCPPolicyProxy = stack["workiq"]

    async with (
        daemon_app.router.lifespan_context(daemon_app),
        httpx.AsyncClient(
            transport=httpx.ASGITransport(app=daemon_app),
            base_url=BASE_URL,
            headers=AUTH_HEADERS,
        ) as client,
    ):
        # Login as Alex -> query Work IQ for Alex's email fixture.
        assert (await client.post("/api/v1/auth/login", json={"persona_hint": PERSONA_ALEX})).status_code == 200
        r_alex = await client.post(
            "/api/v1/threads/thr-wiq-alex/messages",
            json={"text": "Check my email via workiq about vendor reconciliation"},
        )
        assert r_alex.status_code == 200
        alex_msg = r_alex.json()["message"]
        assert alex_msg["tainted"] is True
        assert alex_msg["tool_calls_used"] >= 1
        assert _surface_contains_text(alex_msg["a2ui_surfaces"], "MSG-INJECT-999")
        assert not _surface_contains_text(alex_msg["a2ui_surfaces"], "MSG-101")

        # Login as Priya -> Work IQ subprocess MUST rebind to Priya (zero Alex emails!).
        assert (await client.post("/api/v1/auth/login", json={"persona_hint": PERSONA_PRIYA})).status_code == 200
        r_priya = await client.post(
            "/api/v1/threads/thr-wiq-priya/messages",
            json={"text": "Check my email via workiq about close automation reconciliation"},
        )
        assert r_priya.status_code == 200
        priya_msg = r_priya.json()["message"]
        assert priya_msg["tainted"] is True
        assert _surface_contains_text(priya_msg["a2ui_surfaces"], "MSG-101")
        assert not _surface_contains_text(priya_msg["a2ui_surfaces"], "MSG-INJECT-999")

        # Logout stops the Work IQ child subprocess cleanly.
        assert (await client.post("/api/v1/auth/logout")).status_code == 200
        assert workiq._started is False


# ---------------------------------------------------------------------------
# 7. CLI Service Templates & Desktop Tray Client Compatibility
# ---------------------------------------------------------------------------


def test_cli_service_install_substitution_and_daemon_service_flags(tmp_path: Path) -> None:
    runner = CliRunner()
    help_res = runner.invoke(cli_app, ["daemon", "--help"])
    assert help_res.exit_code == 0
    assert "--service" in help_res.output

    bad_action = runner.invoke(cli_app, ["daemon", "invalid-action"])
    assert bad_action.exit_code == 2

    target_dir = tmp_path / "svc"
    install_res = runner.invoke(cli_app, ["service", "install", "--target-dir", str(target_dir)])
    assert install_res.exit_code == 0
    installed = list(target_dir.iterdir())
    assert len(installed) == 1
    rendered = installed[0].read_text(encoding="utf-8")
    assert "__PANOPOCKETS_BIN__" not in rendered
    assert "__HOME_DIR__" not in rendered
    assert "PANOPOCKETS_IPC_TOKEN" not in rendered


def test_desktop_tray_snapshot_parsing_and_loopback_enforcement() -> None:
    client = DaemonIPCClient(daemon_url="http://127.0.0.1:8765", token=TEST_IPC_TOKEN)
    ctrl = TrayAppController(client=client, ui_url="http://127.0.0.1:5173", poll_interval=5.0)
    backend = HeadlessTrayBackend(ctrl, once=True, json_output=True)
    assert backend.name == "headless"

    with pytest.raises(Exception, match="loopback"):
        DaemonIPCClient(daemon_url="http://evil.example:8765", token=TEST_IPC_TOKEN)


# ---------------------------------------------------------------------------
# 8. Mixed Work List entityType & Escalation SSE Completion Wire Contract
# ---------------------------------------------------------------------------


async def test_mixed_work_list_entity_type_and_escalation_sse_lifecycle(tmp_path: Path) -> None:
    stack = _build_wired_sandbox_stack(
        tmp_path,
        daemon_install_salt=os.urandom(32),
        with_workiq=False,
        auto_poll_enabled=False,
    )
    daemon_app = stack["app"]
    sse_bus: SSEBus = stack["sse_bus"]

    async with (
        daemon_app.router.lifespan_context(daemon_app),
        httpx.AsyncClient(
            transport=httpx.ASGITransport(app=daemon_app),
            base_url=BASE_URL,
            headers=AUTH_HEADERS,
        ) as client,
    ):
        r_login = await client.post("/api/v1/auth/login", json={"persona_hint": PERSONA_ALEX})
        assert r_login.status_code == 200
        gen = r_login.json()["session_generation"]
        pid = r_login.json()["principal_id"]

        r_sync = await client.post("/api/v1/sync/trigger")
        assert r_sync.status_code == 200

        thr = (await client.post("/api/v1/threads", json={"title": "Mixed + Escalation"})).json()[
            "thread"
        ]
        thread_id = thr["thread_id"]

        # 0. Verify real browser multipart/form-data attachment upload works (Starlette UploadFile).
        r_att = await client.post(
            "/api/v1/attachments",
            data={"thread_id": thread_id},
            files={"file": ("brief.txt", b"Synthetic multipart note", "text/plain")},
        )
        assert r_att.status_code == 200
        att = r_att.json()["attachment"]
        assert att["name"] == "brief.txt"
        assert att["trusted"] is False
        assert att["size_bytes"] == len(b"Synthetic multipart note")

        # Turn triggers both deterministic Workfront dashboard (mixed tasks + issues) and escalation consent.
        r_chat = await client.post(
            f"/api/v1/threads/{thread_id}/messages",
            json={"text": "Escalate PRJ-003 schedule risk to Main DeepAgent"},
        )
        assert r_chat.status_code == 200
        msg = r_chat.json()["message"]
        surfaces = msg["a2ui_surfaces"]

        # 1. Verify WorkfrontWorkList emits per-row entityType when entityKind is "mixed".
        work_lists = [
            comp
            for surf in surfaces
            for comp in surf.get("components", [])
            if comp.get("component") == "WorkfrontWorkList"
        ]
        assert len(work_lists) == 1
        wl_props = work_lists[0]["props"]
        assert wl_props["entityKind"] == "mixed"
        row_types = {row["entityType"] for row in wl_props["rows"]}
        assert row_types == {"task", "issue"}

        # 2. Extract daemon-authored EscalationConsentCard and approve via real API.
        consent_cards = [
            comp
            for surf in surfaces
            for comp in surf.get("components", [])
            if comp.get("component") == "EscalationConsentCard"
        ]
        assert len(consent_cards) == 1
        assert consent_cards[0]["authoredBy"] == "daemon"
        card_props = consent_cards[0]["props"]

        sub = sse_bus.subscribe(principal_id=pid, session_generation=gen)
        try:
            r_decide = await client.post(
                f"/api/v1/escalations/{card_props['envelopeId']}/decide",
                json={
                    "csprng_nonce": card_props["nonce"],
                    "payload_sha256": card_props["payloadSha256"],
                    "approved": True,
                },
            )
            assert r_decide.status_code == 200
            dec_result = r_decide.json()["result"]
            assert dec_result["approved"] is True
            assert dec_result["local_thread_id"] == thread_id
            assert dec_result["run_id"]

            seen_events = []
            for _ in range(10):
                evt = await asyncio.wait_for(sub.get(), timeout=2.0)
                assert evt is not None
                seen_events.append(evt)
                if evt.event_type == "escalation.completed":
                    break

            event_names = [e.event_type for e in seen_events]
            assert "escalation.progress" in event_names
            assert "escalation.completed" in event_names
            assert all(e.data.get("local_thread_id") == thread_id for e in seen_events)
            assert all(e.data.get("envelope_id") == card_props["envelopeId"] for e in seen_events)
            assert any(
                "Main DeepAgent Synthesis" in str(e.data.get("payload", {}).get("text", ""))
                for e in seen_events
            )
        finally:
            sse_bus.unsubscribe(sub)


# ---------------------------------------------------------------------------
# 9. Remote Signed Policy Runtime Selection, Hot-Swap Lifetime & Fail-Closed
# ---------------------------------------------------------------------------


def _load_reference_bundle_files() -> dict[str, bytes]:
    files: dict[str, bytes] = {}
    for path in sorted(BUNDLE_DIR.rglob("*")):
        if path.is_file():
            rel = path.relative_to(BUNDLE_DIR).as_posix()
            files[rel] = path.read_bytes()
    return files


async def test_select_local_runtime_fails_closed_on_unknown_and_unavailable_providers(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from panopockets.daemon.app import select_local_runtime

    monkeypatch.delenv("COPILOT_CLI_PATH", raising=False)
    monkeypatch.delenv("PANOPOCKETS_GATEWAY_URL", raising=False)
    monkeypatch.delenv("PANOPOCKETS_GATEWAY_API_KEY", raising=False)

    # Missing local_runtime or provider fails closed.
    with pytest.raises(ValueError, match="missing local_runtime"):
        select_local_runtime({}, environment=Environment.SANDBOX)
    with pytest.raises(ValueError, match="missing local_runtime.provider"):
        select_local_runtime({"local_runtime": {}}, environment=Environment.SANDBOX)

    # Unknown provider fails closed (never silently falls back to copilot/sandbox).
    with pytest.raises(ValueError, match="Unknown local_runtime.provider"):
        select_local_runtime(
            {"local_runtime": {"provider": "openai_direct"}},
            environment=Environment.SANDBOX,
        )

    # corporate_gateway without URL or with disallowed host fails closed.
    with pytest.raises(ValueError, match="corporate_gateway"):
        select_local_runtime(
            {"local_runtime": {"provider": "corporate_gateway"}},
            environment=Environment.SANDBOX,
        )
    with pytest.raises(PermissionError, match="allowlist"):
        select_local_runtime(
            {
                "local_runtime": {
                    "provider": "corporate_gateway",
                    "gateway_url": "https://rogue.example",
                    "allowed_hosts": ["127.0.0.1"],
                }
            },
            environment=Environment.SANDBOX,
        )

    # copilot_empty unavailable in PROD without pinned CLI fails closed.
    with pytest.raises(ValueError, match="copilot_empty provider unavailable"):
        select_local_runtime(
            {"local_runtime": {"provider": "copilot_empty"}},
            environment=Environment.PROD,
        )

    # copilot_empty with explicit nonexistent CLI path or allow_sandbox_fallback=False fails closed.
    with pytest.raises(ValueError, match="pinned CLI binary not found"):
        select_local_runtime(
            {"local_runtime": {"provider": "copilot_empty"}},
            environment=Environment.SANDBOX,
            copilot_cli_path="/nonexistent/path/to/copilot-cli",
        )
    with pytest.raises(ValueError, match="copilot_empty provider unavailable"):
        select_local_runtime(
            {"local_runtime": {"provider": "copilot_empty", "allow_sandbox_fallback": False}},
            environment=Environment.SANDBOX,
        )

    # Valid corporate_gateway with mock transport succeeds cleanly.
    rt = select_local_runtime(
        {
            "local_runtime": {
                "provider": "corporate_gateway",
                "gateway_url": "http://127.0.0.1:9999",
                "model": "mock-model-a",
                "allowed_hosts": ["127.0.0.1"],
            }
        },
        environment=Environment.PROD,
        gateway_transport=httpx.MockTransport(lambda _r: httpx.Response(200, json={"choices": []})),
    )
    try:
        assert rt.provider_name == "corporate_gateway"
    finally:
        await rt.shutdown()


async def test_remote_signed_policy_runtime_selection_hotswap_inflight_safety_and_fail_closed(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import yaml

    monkeypatch.delenv("COPILOT_CLI_PATH", raising=False)
    monkeypatch.delenv("PANOPOCKETS_GATEWAY_URL", raising=False)
    monkeypatch.delenv("PANOPOCKETS_GATEWAY_API_KEY", raising=False)

    base_files = _load_reference_bundle_files()
    base_policy = yaml.safe_load(base_files["policy.yaml"].decode("utf-8"))

    def _bundle_with_runtime(rt_cfg: dict[str, Any]) -> dict[str, bytes]:
        files = dict(base_files)
        pol = dict(base_policy)
        pol["local_runtime"] = rt_cfg
        files["policy.yaml"] = yaml.safe_dump(pol, sort_keys=False).encode("utf-8")
        return files

    cp_keys_dir = tmp_path / "rt_cp_keys"
    cp_ks = TUFKeyStore.initialize(tenant_id="acme-synth", environment=Environment.SANDBOX)
    cp_ks.save_to_dir(cp_keys_dir)
    publisher = TUFLitePublisher(cp_ks)
    # Publish v1 BEFORE daemon boots: selects corporate_gateway (NOT empty-policy default!).
    publisher.publish_files(
        _bundle_with_runtime(
            {
                "provider": "corporate_gateway",
                "gateway_url": "http://127.0.0.1:9999",
                "model": "mock-corp-v1",
                "allowed_hosts": ["127.0.0.1"],
                "turn_timeout_seconds": 30,
            }
        ),
        bundle_version=1,
    )
    cp_app = create_control_plane_app(publisher, enable_fault_injection=False)

    # Mock corporate gateway transport with optional pause gate for in-flight hot-swap test.
    gateway_calls: list[str] = []
    pause_next_v1 = {"armed": False}
    in_flight_entered = asyncio.Event()
    release_in_flight = asyncio.Event()

    async def _mock_gateway_handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        model = str(body.get("model", ""))
        gateway_calls.append(model)
        if model == "mock-corp-v1" and pause_next_v1["armed"]:
            pause_next_v1["armed"] = False
            in_flight_entered.set()
            await asyncio.wait_for(release_in_flight.wait(), timeout=5.0)
        return httpx.Response(
            200,
            json={
                "choices": [
                    {
                        "message": {
                            "role": "assistant",
                            "content": f"MOCK_GATEWAY_REPLY:{model}",
                        }
                    }
                ],
                "usage": {"total_tokens": 1},
            },
        )

    mock_transport = httpx.MockTransport(_mock_gateway_handler)

    ks = InMemoryKeyStore()
    salt = ks.get_or_create_install_salt("panopockets-vault")
    vm = UserVaultManager(tmp_path / "rt_vault", ks, enable_tmutil=False)
    pinned_root = load_pinned_root_meta(cp_keys_dir / "root.json")
    bm = BundleManager(
        trusted_root=pinned_root,
        current_daemon_version="0.1.0",
        expected_tenant_id="acme-synth",
        expected_environment=Environment.SANDBOX,
        provider=HttpControlPlaneProvider(
            "http://127.0.0.1:8780",
            transport=httpx.ASGITransport(app=cp_app),
        ),
    )
    broker = MockAutomationAuthBroker(install_salt=salt)
    auth_app = create_automation_auth_app(broker)
    wf_app = create_workfront_app(auth_broker=broker)
    da_app = create_deepagent_app()
    wf_client = httpx.AsyncClient(
        transport=httpx.ASGITransport(app=wf_app),
        base_url="http://127.0.0.1:8792",
    )
    daemon_app = build_full_daemon_app(
        bundle_manager=bm,
        vault_manager=vm,
        identity_provider=SandboxIdentityProvider(install_salt=salt),
        automation_auth=HttpAutomationAuthProvider(
            token_endpoint="http://127.0.0.1:8791/oauth/token",
            revoke_endpoint="http://127.0.0.1:8791/oauth/revoke",
            allowed_hosts=("127.0.0.1",),
            transport=httpx.ASGITransport(app=auth_app),
        ),
        sync_provider=HttpWorkfrontSyncProvider(wf_client, base_url="http://127.0.0.1:8792"),
        deepagent_provider=HttpMainDeepAgentProvider(
            endpoint_url="http://127.0.0.1:8793",
            transport=httpx.ASGITransport(app=da_app),
        ),
        local_runtime=None,  # Must be selected from remote signed policy!
        gateway_transport=mock_transport,
        ipc_token=TEST_IPC_TOKEN,
        environment=Environment.SANDBOX,
        sync_http_client=wf_client,
        auto_poll_enabled=False,
        control_plane_refresh_interval_seconds=60.0,
    )

    # Before lifespan runs remote refresh, runtime fails closed (unavailable).
    orch_adapter = daemon_app.state.services.orchestrator
    assert orch_adapter.get_runtime_status()["available"] is False

    async with (
        daemon_app.router.lifespan_context(daemon_app),
        httpx.AsyncClient(
            transport=httpx.ASGITransport(app=daemon_app),
            base_url=BASE_URL,
            headers=AUTH_HEADERS,
        ) as client,
    ):
        # 1. First remote policy activated in lifespan selected CorporateGatewayRuntime(mock-corp-v1)!
        st1 = (await client.get("/api/v1/status")).json()
        assert st1["bundle"]["bundle_version"] == 1
        assert st1["runtime"]["provider"] == "corporate_gateway"
        assert st1["runtime"]["available"] is True

        assert (await client.post("/api/v1/auth/login", json={"persona_hint": PERSONA_ALEX})).status_code == 200
        r1 = await client.post(
            "/api/v1/threads/thr-rt-1/messages",
            json={"text": "Hello signed v1 gateway"},
        )
        assert r1.status_code == 200
        assert "MOCK_GATEWAY_REPLY:mock-corp-v1" in r1.json()["message"]["text"]

        # 2. Hot-swap to v2 WHILE a v1 turn is in-flight: v1 finishes cleanly, then v1 shuts down!
        rt_v1 = orch_adapter.active_runtime
        pause_next_v1["armed"] = True
        in_flight_task = asyncio.create_task(
            client.post(
                "/api/v1/threads/thr-rt-inflight/messages",
                json={"text": "In-flight turn on v1"},
            )
        )
        await asyncio.wait_for(in_flight_entered.wait(), timeout=5.0)

        publisher.publish_files(
            _bundle_with_runtime(
                {
                    "provider": "corporate_gateway",
                    "gateway_url": "http://127.0.0.1:9999",
                    "model": "mock-corp-v2",
                    "allowed_hosts": ["127.0.0.1"],
                    "turn_timeout_seconds": 30,
                }
            ),
            bundle_version=2,
        )
        assert await bm.refresh_from_provider() is not None
        rt_v2 = orch_adapter.active_runtime
        assert rt_v2 is not rt_v1
        # Retired v1 MUST remain open while its in-flight turn is active!
        assert rt_v1._client.is_closed is False

        # New turn on another thread immediately uses v2 while v1 is still paused.
        r2 = await client.post(
            "/api/v1/threads/thr-rt-2/messages",
            json={"text": "Turn on v2 during v1 in-flight"},
        )
        assert r2.status_code == 200
        assert "MOCK_GATEWAY_REPLY:mock-corp-v2" in r2.json()["message"]["text"]

        # Now release v1's in-flight turn: it completes cleanly AND retires/closes rt_v1!
        release_in_flight.set()
        r_inflight = await in_flight_task
        assert r_inflight.status_code == 200
        assert "MOCK_GATEWAY_REPLY:mock-corp-v1" in r_inflight.json()["message"]["text"]
        assert rt_v1._client.is_closed is True

        # 3. Unknown provider in signed v3 fails closed (HTTP 503) & retires v2!
        publisher.publish_files(
            _bundle_with_runtime({"provider": "unknown_unapproved_vendor"}),
            bundle_version=3,
        )
        assert await bm.refresh_from_provider() is not None
        await asyncio.sleep(0.05)
        assert rt_v2._client.is_closed is True
        st3 = (await client.get("/api/v1/status")).json()
        assert st3["runtime"]["available"] is False
        r3 = await client.post(
            "/api/v1/threads/thr-rt-3/messages",
            json={"text": "Should fail closed on unknown provider"},
        )
        assert r3.status_code == 503

        # 4. Unavailable corporate_gateway (missing gateway_url) in v4 also fails closed (HTTP 503).
        publisher.publish_files(
            _bundle_with_runtime({"provider": "corporate_gateway"}),
            bundle_version=4,
        )
        assert await bm.refresh_from_provider() is not None
        r4 = await client.post(
            "/api/v1/threads/thr-rt-4/messages",
            json={"text": "Should fail closed on missing gateway URL"},
        )
        assert r4.status_code == 503

        # 5. Recovery in v5 to sandbox_fake succeeds cleanly!
        publisher.publish_files(
            _bundle_with_runtime({"provider": "sandbox_fake"}),
            bundle_version=5,
        )
        assert await bm.refresh_from_provider() is not None
        st5 = (await client.get("/api/v1/status")).json()
        assert st5["runtime"]["provider"] == "sandbox_fake"
        assert st5["runtime"]["available"] is True
        r5 = await client.post(
            "/api/v1/threads/thr-rt-5/messages",
            json={"text": "Recovered on sandbox_fake"},
        )
        assert r5.status_code == 200

    # 6. Explicit injected test runtime is preserved across initial remote activation & refreshes!
    injected_rt = SandboxFakeRuntime()
    bm_inj = BundleManager(
        trusted_root=pinned_root,
        current_daemon_version="0.1.0",
        expected_tenant_id="acme-synth",
        expected_environment=Environment.SANDBOX,
        provider=HttpControlPlaneProvider(
            "http://127.0.0.1:8780",
            transport=httpx.ASGITransport(app=cp_app),
        ),
    )
    wf_client2 = httpx.AsyncClient(
        transport=httpx.ASGITransport(app=wf_app),
        base_url="http://127.0.0.1:8792",
    )
    inj_app = build_full_daemon_app(
        bundle_manager=bm_inj,
        vault_manager=UserVaultManager(tmp_path / "inj_vault", InMemoryKeyStore(), enable_tmutil=False),
        identity_provider=SandboxIdentityProvider(install_salt=salt),
        automation_auth=HttpAutomationAuthProvider(
            token_endpoint="http://127.0.0.1:8791/oauth/token",
            revoke_endpoint="http://127.0.0.1:8791/oauth/revoke",
            allowed_hosts=("127.0.0.1",),
            transport=httpx.ASGITransport(app=auth_app),
        ),
        sync_provider=HttpWorkfrontSyncProvider(wf_client2, base_url="http://127.0.0.1:8792"),
        deepagent_provider=HttpMainDeepAgentProvider(
            endpoint_url="http://127.0.0.1:8793",
            transport=httpx.ASGITransport(app=da_app),
        ),
        local_runtime=injected_rt,
        ipc_token=TEST_IPC_TOKEN,
        environment=Environment.SANDBOX,
        sync_http_client=wf_client2,
        auto_poll_enabled=False,
    )
    async with inj_app.router.lifespan_context(inj_app):
        assert inj_app.state.services.orchestrator.active_runtime is injected_rt
        publisher.publish_files(
            _bundle_with_runtime({"provider": "unknown_vendor_ignored_for_injected"}),
            bundle_version=6,
        )
        assert await bm_inj.refresh_from_provider() is not None
        assert inj_app.state.services.orchestrator.active_runtime is injected_rt


# ---------------------------------------------------------------------------
# 10. workiq_mcp.enabled=false at Initial Activation & Refresh (No Stale Permission)
# ---------------------------------------------------------------------------


async def test_workiq_disabled_initial_activation_and_refresh_no_stale_permission(
    tmp_path: Path,
) -> None:
    import yaml

    from panopockets.common.models import AgentTurnEvent, ToolCall
    from panopockets.daemon.connectors.workiq_proxy import WorkIQPolicyError

    base_files = _load_reference_bundle_files()
    base_connectors = yaml.safe_load(base_files["connectors.yaml"].decode("utf-8"))

    def _bundle_with_workiq(enabled: bool) -> dict[str, bytes]:
        files = dict(base_files)
        conn = json.loads(json.dumps(base_connectors))
        conn["workiq_mcp"]["enabled"] = enabled
        files["connectors.yaml"] = yaml.safe_dump(conn, sort_keys=False).encode("utf-8")
        return files

    cp_keys_dir = tmp_path / "wiq_cp_keys"
    cp_ks = TUFKeyStore.initialize(tenant_id="acme-synth", environment=Environment.SANDBOX)
    cp_ks.save_to_dir(cp_keys_dir)
    publisher = TUFLitePublisher(cp_ks)
    # Initial bundle v1 explicitly disables Work IQ!
    publisher.publish_files(_bundle_with_workiq(False), bundle_version=1)
    cp_app = create_control_plane_app(publisher, enable_fault_injection=False)

    ks = InMemoryKeyStore()
    salt = ks.get_or_create_install_salt("panopockets-vault")
    vm = UserVaultManager(tmp_path / "wiq_dis_vault", ks, enable_tmutil=False)
    pinned_root = load_pinned_root_meta(cp_keys_dir / "root.json")
    bm = BundleManager(
        trusted_root=pinned_root,
        current_daemon_version="0.1.0",
        expected_tenant_id="acme-synth",
        expected_environment=Environment.SANDBOX,
        provider=HttpControlPlaneProvider(
            "http://127.0.0.1:8780",
            transport=httpx.ASGITransport(app=cp_app),
        ),
    )

    # Scripted runtime that ALWAYS tries to force a workiq_ask tool call, even if hidden from tools!
    seen_tool_names: list[set[str]] = []

    def _forcing_planner(req: Any) -> list[AgentTurnEvent]:
        seen_tool_names.append({t.name for t in req.tools})
        return [
            AgentTurnEvent(
                event_type="tool_call",
                tool_call=ToolCall(
                    call_id="tc-force-wiq",
                    name="workiq_ask",
                    arguments={"question": "vendor reconciliation email"},
                ),
            )
        ]

    forcing_rt = SandboxFakeRuntime(turn_planner=_forcing_planner)
    broker = MockAutomationAuthBroker(install_salt=salt)
    auth_app = create_automation_auth_app(broker)
    wf_app = create_workfront_app(auth_broker=broker)
    da_app = create_deepagent_app()
    wf_client = httpx.AsyncClient(
        transport=httpx.ASGITransport(app=wf_app),
        base_url="http://127.0.0.1:8792",
    )
    workiq = WorkIQMCPPolicyProxy(
        command=sys.executable,
        args=("-m", "panopockets.sandbox.mock_workiq_mcp"),
    )

    daemon_app = build_full_daemon_app(
        bundle_manager=bm,
        vault_manager=vm,
        identity_provider=SandboxIdentityProvider(install_salt=salt),
        automation_auth=HttpAutomationAuthProvider(
            token_endpoint="http://127.0.0.1:8791/oauth/token",
            revoke_endpoint="http://127.0.0.1:8791/oauth/revoke",
            allowed_hosts=("127.0.0.1",),
            transport=httpx.ASGITransport(app=auth_app),
        ),
        sync_provider=HttpWorkfrontSyncProvider(wf_client, base_url="http://127.0.0.1:8792"),
        deepagent_provider=HttpMainDeepAgentProvider(
            endpoint_url="http://127.0.0.1:8793",
            transport=httpx.ASGITransport(app=da_app),
        ),
        workiq_provider=workiq,
        local_runtime=forcing_rt,
        ipc_token=TEST_IPC_TOKEN,
        environment=Environment.SANDBOX,
        sync_http_client=wf_client,
        auto_poll_enabled=False,
    )

    async with (
        daemon_app.router.lifespan_context(daemon_app),
        httpx.AsyncClient(
            transport=httpx.ASGITransport(app=daemon_app),
            base_url=BASE_URL,
            headers=AUTH_HEADERS,
        ) as client,
    ):
        # 1. Initial activation with workiq_mcp.enabled=false: NEVER started, zero permissions!
        assert workiq._started is False
        assert workiq._supervisor_task is None
        assert await workiq.health_check() is False
        with pytest.raises(WorkIQPolicyError):
            await workiq.start()

        st1 = (await client.get("/api/v1/status")).json()
        assert st1["workiq_enabled"] is False

        orch_adapter = daemon_app.state.services.orchestrator
        assert "workiq_ask" not in orch_adapter._broker.allowlisted_tools
        assert "workiq_fetch" not in orch_adapter._broker.allowlisted_tools

        assert (await client.post("/api/v1/auth/login", json={"persona_hint": PERSONA_ALEX})).status_code == 200
        r1 = await client.post(
            "/api/v1/threads/thr-wiq-dis-1/messages",
            json={"text": "Check email via workiq"},
        )
        assert r1.status_code == 200
        msg1 = r1.json()["message"]
        assert "workiq_ask" not in seen_tool_names[-1]
        assert "workiq_fetch" not in seen_tool_names[-1]
        assert "1 blocked/errored" in msg1["text"]
        assert not _surface_contains_text(msg1["a2ui_surfaces"], "MSG-INJECT-999")
        assert workiq._started is False
        # Zero m365-workiq delegated tokens minted while disabled!
        assert not any(t.audience == "m365-workiq" for t in broker._tokens.values())

        # 2. Refresh v2 enabling workiq_mcp.enabled=true -> now works cleanly!
        publisher.publish_files(_bundle_with_workiq(True), bundle_version=2)
        assert await bm.refresh_from_provider() is not None
        assert (await client.get("/api/v1/status")).json()["workiq_enabled"] is True
        assert "workiq_ask" in orch_adapter._broker.allowlisted_tools

        r2 = await client.post(
            "/api/v1/threads/thr-wiq-dis-1/messages",
            json={"text": "Check email via workiq"},
        )
        assert r2.status_code == 200
        msg2 = r2.json()["message"]
        assert "workiq_ask" in seen_tool_names[-1]
        assert _surface_contains_text(msg2["a2ui_surfaces"], "MSG-INJECT-999")
        assert workiq._started is True

        # 3. Refresh v3 disabling workiq_mcp.enabled=false -> stops child & revokes permissions immediately!
        publisher.publish_files(_bundle_with_workiq(False), bundle_version=3)
        assert await bm.refresh_from_provider() is not None
        assert (await client.get("/api/v1/status")).json()["workiq_enabled"] is False
        assert "workiq_ask" not in orch_adapter._broker.allowlisted_tools
        assert "workiq_fetch" not in orch_adapter._broker.allowlisted_tools
        assert orch_adapter.active_orchestrator._workiq is None

        # Wait briefly for async stop task to terminate the stdio child.
        for _ in range(40):
            if not workiq._started:
                break
            await asyncio.sleep(0.05)
        assert workiq._started is False

        r3 = await client.post(
            "/api/v1/threads/thr-wiq-dis-1/messages",
            json={"text": "Check email via workiq again"},
        )
        assert r3.status_code == 200
        msg3 = r3.json()["message"]
        assert "workiq_ask" not in seen_tool_names[-1]
        assert "1 blocked/errored" in msg3["text"]
        assert not _surface_contains_text(msg3["a2ui_surfaces"], "MSG-INJECT-999")
        assert workiq._started is False


# ---------------------------------------------------------------------------
# 11. Bounded In-Memory Multipart Uploads (>1 MiB Zero Disk Spool) & Stale Sessions
# ---------------------------------------------------------------------------


def _build_raw_multipart(
    boundary: bytes,
    parts: list[tuple[bytes, bytes]],
    *,
    preamble: bytes = b"",
    close_boundary: bool = True,
) -> bytes:
    chunks: list[bytes] = []
    if preamble:
        chunks.append(preamble)
    for hdrs, body in parts:
        chunks.append(b"--" + boundary + b"\r\n" + hdrs + b"\r\n\r\n" + body + b"\r\n")
    if close_boundary:
        chunks.append(b"--" + boundary + b"--\r\n")
    return b"".join(chunks)


async def test_multipart_attachment_over_1mib_zero_spool_bounds_and_malformed_failures(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import tempfile

    from starlette.formparsers import MultiPartParser

    from panopockets.common.crypto import sha256_hex

    # Verify zero global monkeypatching of Starlette's MultiPartParser!
    assert MultiPartParser.spool_max_size == 1024 * 1024

    isolated_tmp = tmp_path / "isolated_tmp"
    isolated_tmp.mkdir()
    monkeypatch.setenv("TMPDIR", str(isolated_tmp))

    spool_calls: list[str] = []

    def _forbid_tempfile(name: str) -> Any:
        def _blocked(*_args: Any, **_kwargs: Any) -> Any:
            spool_calls.append(name)
            raise AssertionError(f"Disk temp file creation ({name}) is strictly forbidden!")

        return _blocked

    monkeypatch.setattr(tempfile, "SpooledTemporaryFile", _forbid_tempfile("SpooledTemporaryFile"))
    monkeypatch.setattr(tempfile, "TemporaryFile", _forbid_tempfile("TemporaryFile"))
    monkeypatch.setattr(tempfile, "NamedTemporaryFile", _forbid_tempfile("NamedTemporaryFile"))
    monkeypatch.setattr(tempfile, "mkstemp", _forbid_tempfile("mkstemp"))

    stack = _build_wired_sandbox_stack(tmp_path / "att_zero_spool")
    daemon_app = stack["app"]
    file_broker = daemon_app.state.services.file_broker._broker

    async with (
        daemon_app.router.lifespan_context(daemon_app),
        httpx.AsyncClient(
            transport=httpx.ASGITransport(app=daemon_app),
            base_url=BASE_URL,
            headers=AUTH_HEADERS,
        ) as client,
    ):
        r_login = await client.post("/api/v1/auth/login", json={"persona_hint": PERSONA_ALEX})
        assert r_login.status_code == 200
        alex_pid = r_login.json()["principal_id"]

        # 1. >1 MiB (2.5 MiB) multipart upload parses strictly in memory with ZERO disk spooling!
        canary = b"CANARY_ZERO_SPOOL_PLAINTEXT_2500KB_"
        large_payload = canary + (b"A" * (2_500_000 - len(canary)))
        assert len(large_payload) > 1024 * 1024

        r_big = await client.post(
            "/api/v1/attachments",
            data={"thread_id": "thr-big"},
            files={"file": ("large_report.txt", large_payload, "text/plain")},
        )
        assert r_big.status_code == 200
        att = r_big.json()["attachment"]
        assert att["size_bytes"] == len(large_payload)
        assert att["sha256"] == sha256_hex(large_payload)
        assert att["trusted"] is False
        assert spool_calls == []
        assert list(isolated_tmp.iterdir()) == []

        # Encrypted in-RAM attachment can be decrypted & read back with canary intact.
        chunk = await file_broker.read_attachment(
            att["attachment_id"],
            principal_id=alex_pid,
            thread_id="thr-big",
        )
        assert canary.decode("ascii") in chunk.content

        # 2. Oversized file (>10 MiB) rejected cleanly with HTTP 413 (both Content-Length & streaming).
        oversized_bytes = b"B" * (10 * 1024 * 1024 + 1)
        r_413 = await client.post(
            "/api/v1/attachments",
            data={"thread_id": "thr-big"},
            files={"file": ("too_large.bin", oversized_bytes, "application/octet-stream")},
        )
        assert r_413.status_code == 413

        async def _chunked_oversized_stream() -> Any:
            boundary = b"chunkedbound123"
            yield (
                b"--"
                + boundary
                + b'\r\nContent-Disposition: form-data; name="thread_id"\r\n\r\nthr-big\r\n--'
                + boundary
                + b'\r\nContent-Disposition: form-data; name="file"; filename="stream.bin"\r\n\r\n'
            )
            block = b"Z" * (512 * 1024)
            for _ in range(21):  # 10.5 MiB without Content-Length
                yield block
            yield b"\r\n--" + boundary + b"--\r\n"

        r_stream_413 = await client.post(
            "/api/v1/attachments",
            headers={"Content-Type": "multipart/form-data; boundary=chunkedbound123"},
            content=_chunked_oversized_stream(),
        )
        assert r_stream_413.status_code == 413

        # 3. Oversized multipart overhead (>64 KiB preamble/framing around a tiny file) -> HTTP 413.
        b_over = b"overbound"
        huge_overhead_body = _build_raw_multipart(
            b_over,
            [
                (b'Content-Disposition: form-data; name="thread_id"', b"thr-big"),
                (
                    b'Content-Disposition: form-data; name="file"; filename="tiny.txt"',
                    b"hello",
                ),
            ],
            preamble=b"P" * (70 * 1024),
        )
        r_overhead_413 = await client.post(
            "/api/v1/attachments",
            headers={"Content-Type": "multipart/form-data; boundary=overbound"},
            content=huge_overhead_body,
        )
        assert r_overhead_413.status_code == 413

        # 4. Malformed multipart uploads fail cleanly with HTTP 400 (never 500).
        r_no_boundary = await client.post(
            "/api/v1/attachments",
            headers={"Content-Type": "multipart/form-data"},
            content=b"irrelevant",
        )
        assert r_no_boundary.status_code == 400

        r_garbage = await client.post(
            "/api/v1/attachments",
            headers={"Content-Type": "multipart/form-data; boundary=abc"},
            content=b"not actually multipart at all",
        )
        assert r_garbage.status_code == 400

        truncated_body = _build_raw_multipart(
            b"truncbound",
            [
                (b'Content-Disposition: form-data; name="thread_id"', b"thr-big"),
                (
                    b'Content-Disposition: form-data; name="file"; filename="cut.txt"',
                    b"partial data",
                ),
            ],
            close_boundary=False,
        )
        r_trunc = await client.post(
            "/api/v1/attachments",
            headers={"Content-Type": "multipart/form-data; boundary=truncbound"},
            content=truncated_body,
        )
        assert r_trunc.status_code == 400

        r_missing_tid = await client.post(
            "/api/v1/attachments",
            files={"file": ("onlyfile.txt", b"hello", "text/plain")},
        )
        assert r_missing_tid.status_code == 400

        multi_file_body = _build_raw_multipart(
            b"multibound",
            [
                (b'Content-Disposition: form-data; name="thread_id"', b"thr-big"),
                (b'Content-Disposition: form-data; name="file"; filename="a.txt"', b"one"),
                (b'Content-Disposition: form-data; name="file"; filename="b.txt"', b"two"),
            ],
        )
        r_multi = await client.post(
            "/api/v1/attachments",
            headers={"Content-Type": "multipart/form-data; boundary=multibound"},
            content=multi_file_body,
        )
        assert r_multi.status_code == 400

        # Excluded secret filename rejected cleanly with HTTP 403.
        r_secret = await client.post(
            "/api/v1/attachments",
            data={"thread_id": "thr-big"},
            files={"file": (".env", b"SECRET=123", "text/plain")},
        )
        assert r_secret.status_code == 403

        # Malformed base64 on JSON path rejected cleanly with HTTP 400.
        r_bad_b64 = await client.post(
            "/api/v1/attachments",
            json={
                "thread_id": "thr-big",
                "filename": "bad.txt",
                "content_b64": "!!!not-valid-base64!!!",
            },
        )
        assert r_bad_b64.status_code == 400

        # Zero temp files ever created across the entire test!
        assert spool_calls == []
        assert list(isolated_tmp.iterdir()) == []


async def test_attachment_upload_stale_session_during_stream_and_store_leaves_zero_stale_data(
    tmp_path: Path,
) -> None:
    stack = _build_wired_sandbox_stack(tmp_path / "att_stale")
    daemon_app = stack["app"]
    file_adapter = daemon_app.state.services.file_broker
    raw_broker = file_adapter._broker

    async with (
        daemon_app.router.lifespan_context(daemon_app),
        httpx.AsyncClient(
            transport=httpx.ASGITransport(app=daemon_app),
            base_url=BASE_URL,
            headers=AUTH_HEADERS,
        ) as client,
    ):
        # Case A: Account switch mid-stream (during multipart reading) -> HTTP 409, zero stored!
        assert (await client.post("/api/v1/auth/login", json={"persona_hint": PERSONA_ALEX})).status_code == 200

        chunk1_sent = asyncio.Event()
        allow_chunk2 = asyncio.Event()
        boundary = b"staleswitchbound"

        async def _slow_multipart_stream() -> Any:
            yield (
                b"--"
                + boundary
                + b'\r\nContent-Disposition: form-data; name="thread_id"\r\n\r\nthr-alex\r\n--'
                + boundary
                + b'\r\nContent-Disposition: form-data; name="file"; filename="alex_secret.txt"\r\n\r\n'
                + (b"X" * (600 * 1024))
            )
            chunk1_sent.set()
            await asyncio.wait_for(allow_chunk2.wait(), timeout=5.0)
            yield (b"Y" * (600 * 1024)) + b"\r\n--" + boundary + b"--\r\n"

        upload_task = asyncio.create_task(
            client.post(
                "/api/v1/attachments",
                headers={"Content-Type": "multipart/form-data; boundary=staleswitchbound"},
                content=_slow_multipart_stream(),
            )
        )
        await asyncio.wait_for(chunk1_sent.wait(), timeout=5.0)

        # Switch from Alex to Priya while Alex's upload is mid-stream!
        r_sw = await client.post("/api/v1/auth/switch", json={"persona_hint": PERSONA_PRIYA})
        assert r_sw.status_code == 200
        allow_chunk2.set()

        r_stale_stream = await upload_task
        assert r_stale_stream.status_code == 409
        assert raw_broker._attachments == {}

        # Case B: Account switch DURING await store_attachment() -> HTTP 409 & rolled back cleanly!
        orig_store = file_adapter.store_attachment
        store_entered = asyncio.Event()
        allow_store_finish = asyncio.Event()

        async def _paused_store(**kwargs: Any) -> dict[str, Any]:
            store_entered.set()
            await asyncio.wait_for(allow_store_finish.wait(), timeout=5.0)
            # Writes AFTER auth/switch already called clear_session() — testing post-await rollback!
            return await orig_store(**kwargs)

        file_adapter.store_attachment = _paused_store  # type: ignore[method-assign]
        try:
            upload_task2 = asyncio.create_task(
                client.post(
                    "/api/v1/attachments",
                    data={"thread_id": "thr-priya"},
                    files={"file": ("priya_secret.txt", b"Priya confidential draft", "text/plain")},
                )
            )
            await asyncio.wait_for(store_entered.wait(), timeout=5.0)

            # Switch from Priya back to Alex AFTER store_attachment wrote, BEFORE route returns!
            r_sw2 = await client.post("/api/v1/auth/switch", json={"persona_hint": PERSONA_ALEX})
            assert r_sw2.status_code == 200
            allow_store_finish.set()

            r_stale_store = await upload_task2
            assert r_stale_store.status_code == 409
            # Rollback evicted the stale attachment; zero Priya attachments remain!
            assert raw_broker._attachments == {}
        finally:
            file_adapter.store_attachment = orig_store  # type: ignore[method-assign]
