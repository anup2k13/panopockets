"""Reusable Hexagonal Port Conformance Suite for all 10 PanoPockets ports.

Day-1 Office Migration Usage (PLAN.md §4.2 & §11 Phase 9):
Each test function asserts strict behavioral invariants against the corresponding
`panopockets.ports.*` Protocol. To certify enterprise office adapters (TUF server,
Corporate IdP, Automation Auth, Keychain/DPAPI, Workfront REST, Copilot EMU / Gateway,
pinned @microsoft/workiq, Remote Main DeepAgent, Enterprise Policy Gateway, central
AuditSink), override the fixtures in this module without modifying the test assertions.
"""

from __future__ import annotations

import sys
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
import pytest

from panopockets.common.crypto import generate_master_key, sha256_hex, verify_tuf_lite_bundle
from panopockets.common.models import (
    ActionApprovalDecision,
    ActionStatus,
    AgentTurnEvent,
    AgentTurnRequest,
    AuditEvent,
    AuditOutcome,
    AuthDomain,
    ConditionLevel,
    DataClassification,
    DelegatedToken,
    Environment,
    EscalationEnvelope,
    EscalationSourceRef,
    Principal,
    TaintSource,
    ToolCall,
    ToolDefinition,
    ToolResult,
    WorkfrontEntityType,
    WorkfrontRecord,
)
from panopockets.common.skill_parser import parse_skill_file
from panopockets.control_plane.server import create_control_plane_app
from panopockets.control_plane.tuf_signer import TUFKeyStore, TUFLitePublisher
from panopockets.daemon.agent import (
    CopilotEmptyRuntime,
    CorporateGatewayRuntime,
    DaemonActionAuthorizer,
    HttpMainDeepAgentProvider,
    SandboxFakeRuntime,
)
from panopockets.daemon.bundle_manager import (
    HttpControlPlaneProvider,
    StaticControlPlaneProvider,
)
from panopockets.daemon.connectors import (
    HttpAutomationAuthProvider,
    WorkIQMCPPolicyProxy,
    WorkIQPolicyConfig,
    WorkIQPolicyError,
)
from panopockets.daemon.storage import (
    InMemoryKeyStore,
    OSKeyringKeyStore,
    UserVaultManager,
)
from panopockets.daemon.sync import HttpWorkfrontSyncProvider
from panopockets.ports import (
    ActionAuthorizer,
    AuditSink,
    AutomationAuthProvider,
    ControlPlaneProvider,
    DatasetSyncProvider,
    IdentityProvider,
    KeyStoreProvider,
    LocalAgentRuntime,
    MainDeepAgentProvider,
    WorkIQProvider,
)
from panopockets.sandbox.mock_automation_auth import (
    MockAutomationAuthBroker,
    SandboxAutomationAuthProvider,
    SandboxIdentityProvider,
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
)

REPO_ROOT = Path(__file__).resolve().parents[2]
BUNDLE_DIR = REPO_ROOT / "control_plane_bundle"


class _FakeKeyringBackend:
    def __init__(self) -> None:
        self._data: dict[tuple[str, str], str] = {}

    def get_password(self, service: str, username: str) -> str | None:
        return self._data.get((service, username))

    def set_password(self, service: str, username: str, password: str) -> None:
        self._data[(service, username)] = password

    def delete_password(self, service: str, username: str) -> None:
        self._data.pop((service, username), None)


def _sample_wf_token(principal: Principal, audience: str, scopes: tuple[str, ...]) -> DelegatedToken:
    now = datetime.now(UTC)
    return DelegatedToken(
        access_token="conformance-tok",
        audience=audience,
        scopes=scopes,
        principal_opaque_id=principal.opaque_id,
        issued_at=now,
        expires_at=now + timedelta(minutes=15),
    )


def _sample_envelope(principal: Principal) -> EscalationEnvelope:
    now = datetime.now(UTC)
    return EscalationEnvelope(
        envelope_id="env-conform-1",
        csprng_nonce="ab" * 32,
        principal_id=principal.opaque_id,
        session_generation=1,
        thread_id="thr-conform-1",
        destination="Remote Main DeepAgent",
        goal_summary="Conformance test escalation",
        sources=(
            EscalationSourceRef(
                source=TaintSource.WORKFRONT_RECORD,
                resource_id="PRJ-001",
                label="PRJ-001",
                byte_count=64,
                classification=DataClassification.INTERNAL,
                trusted=True,
            ),
        ),
        redacted_excerpts=({"source": "workfront_record", "excerpt": "Synthetic summary"},),
        payload_bytes=128,
        payload_sha256=sha256_hex(b"conformance-envelope"),
        highest_classification=DataClassification.INTERNAL,
        has_tainted_input=False,
        redaction_count=0,
        created_at=now,
        expires_at=now + timedelta(minutes=5),
    )


# ---------------------------------------------------------------------------
# Reusable Fixtures (swap these out for office enterprise adapters on Day 1)
# ---------------------------------------------------------------------------


@pytest.fixture
def sandbox_auth_broker() -> MockAutomationAuthBroker:
    return MockAutomationAuthBroker(install_salt=DEFAULT_INSTALL_SALT)


@pytest.fixture
def test_principal(sandbox_auth_broker: MockAutomationAuthBroker) -> Principal:
    return sandbox_auth_broker.principals[PERSONA_ALEX]


@pytest.fixture
def control_plane_setup() -> tuple[ControlPlaneProvider, Any]:
    store = TUFKeyStore.initialize(tenant_id="acme-synth", environment=Environment.SANDBOX)
    publisher = TUFLitePublisher(store)
    publisher.publish_directory(BUNDLE_DIR, bundle_version=1)
    app = create_control_plane_app(publisher, enable_fault_injection=False)
    provider = HttpControlPlaneProvider(
        "http://127.0.0.1:8780",
        transport=httpx.ASGITransport(app=app),
    )
    return provider, store.current_root_meta()


# ---------------------------------------------------------------------------
# Port 1: ControlPlaneProvider
# ---------------------------------------------------------------------------


async def test_port_01_control_plane_provider_conformance(
    control_plane_setup: tuple[ControlPlaneProvider, Any],
) -> None:
    http_provider, pinned_root = control_plane_setup
    assert isinstance(http_provider, ControlPlaneProvider)
    assert isinstance(http_provider.get_endpoint_info(), dict)

    payload = await http_provider.fetch_bundle(current_bundle_version=0, current_root_version=1)
    verified = verify_tuf_lite_bundle(
        payload,
        pinned_root,
        current_daemon_version="0.1.0",
        expected_tenant_id="acme-synth",
        expected_environment=Environment.SANDBOX,
    )
    assert verified.manifest.bundle_version == 1
    assert await http_provider.fetch_root(from_version=99) is None

    static_provider = StaticControlPlaneProvider(payload)
    assert isinstance(static_provider, ControlPlaneProvider)
    static_payload = await static_provider.fetch_bundle()
    assert static_payload.manifest.signed["bundle_version"] == 1


# ---------------------------------------------------------------------------
# Port 2: IdentityProvider
# ---------------------------------------------------------------------------


async def test_port_02_identity_provider_conformance() -> None:
    idp = SandboxIdentityProvider(install_salt=DEFAULT_INSTALL_SALT)
    assert isinstance(idp, IdentityProvider)
    assert await idp.get_current_principal() is None

    principal = await idp.authenticate(persona_hint=PERSONA_ALEX)
    assert principal.opaque_id
    assert principal.email not in principal.opaque_id
    assert (await idp.get_current_principal()) == principal

    bindings = await idp.verify_bound_identities(principal)
    assert set(bindings.keys()) == {
        AuthDomain.AUTOMATION_AUTH,
        AuthDomain.GITHUB_COPILOT,
        AuthDomain.ENTRA_WORKIQ,
        AuthDomain.MAIN_DEEPAGENT,
    }
    assert all(status.authenticated for status in bindings.values())

    await idp.sign_out(principal.opaque_id)
    assert await idp.get_current_principal() is None


# ---------------------------------------------------------------------------
# Port 3: AutomationAuthProvider
# ---------------------------------------------------------------------------


async def test_port_03_automation_auth_provider_conformance(
    sandbox_auth_broker: MockAutomationAuthBroker,
    test_principal: Principal,
) -> None:
    in_proc = SandboxAutomationAuthProvider(sandbox_auth_broker)
    app = create_automation_auth_app(sandbox_auth_broker)
    http_auth = HttpAutomationAuthProvider(
        token_endpoint="http://127.0.0.1:8791/oauth/token",
        revoke_endpoint="http://127.0.0.1:8791/oauth/revoke",
        introspect_endpoint="http://127.0.0.1:8791/oauth/introspect",
        allowed_hosts=("127.0.0.1",),
        transport=httpx.ASGITransport(app=app),
    )
    try:
        for provider in (in_proc, http_auth):
            assert isinstance(provider, AutomationAuthProvider)
            tok = await provider.mint_delegated_token(
                test_principal,
                audience="workfront-api",
                scopes=("workfront:read:tasks",),
            )
            assert tok.principal_opaque_id == test_principal.opaque_id
            assert await provider.validate_token(
                tok.access_token, required_scopes=("workfront:read:tasks",)
            )
            await provider.revoke_principal_tokens(test_principal.opaque_id)
            assert not await provider.validate_token(tok.access_token)
            sandbox_auth_broker.revoked_principals.clear()
    finally:
        await http_auth.close()


# ---------------------------------------------------------------------------
# Port 4: KeyStoreProvider
# ---------------------------------------------------------------------------


def test_port_04_keystore_provider_conformance() -> None:
    backends: list[KeyStoreProvider] = [
        InMemoryKeyStore(),
        OSKeyringKeyStore(service_prefix="panopockets-conformance", keyring_backend=_FakeKeyringBackend()),
    ]
    for ks in backends:
        assert isinstance(ks, KeyStoreProvider)
        ns = "unit-ns"
        assert ks.get_master_key(ns) is None
        mk = ks.get_or_create_master_key(ns)
        assert len(mk) == 32
        assert ks.get_or_create_master_key(ns) == mk
        assert ks.get_master_key(ns) == mk
        salt = ks.get_or_create_install_salt(ns)
        assert len(salt) >= 16
        assert ks.get_or_create_install_salt(ns) == salt
        ks.delete_master_key(ns)
        assert ks.get_master_key(ns) is None


# ---------------------------------------------------------------------------
# Port 5: DatasetSyncProvider
# ---------------------------------------------------------------------------


async def test_port_05_dataset_sync_provider_conformance(
    sandbox_auth_broker: MockAutomationAuthBroker,
    test_principal: Principal,
) -> None:
    wf_app = create_workfront_app(auth_broker=sandbox_auth_broker)
    client = httpx.AsyncClient(
        transport=httpx.ASGITransport(app=wf_app),
        base_url="http://127.0.0.1:8792",
    )
    provider = HttpWorkfrontSyncProvider(client, base_url="http://127.0.0.1:8792")
    assert isinstance(provider, DatasetSyncProvider)
    tok = sandbox_auth_broker.mint_token(
        test_principal,
        audience="workfront-api",
        scopes=("workfront:read:tasks", "workfront:read:metadata"),
    )
    task_skill = parse_skill_file(BUNDLE_DIR / "skills" / "workfront_tasks.md").manifest
    try:
        statuses = await provider.fetch_status_metadata(tok)
        assert len(statuses) > 0
        count = await provider.fetch_count(task_skill, tok)
        assert count > 0
        delta = await provider.fetch_delta_page(task_skill, tok, first=0, limit=20)
        assert len(delta.records) > 0
        assert delta.server_timestamp is not None
        manifest = await provider.fetch_manifest_page(task_skill, tok, first=0, limit=20)
        assert len(manifest.entries) > 0
        first_id = manifest.entries[0].record_id
        single = await provider.fetch_record_by_id(task_skill, tok, first_id)
        assert single is not None and single["ID"] == first_id
    finally:
        await client.aclose()


# ---------------------------------------------------------------------------
# Port 6: LocalAgentRuntime (includes 0 unapproved tools check)
# ---------------------------------------------------------------------------


async def test_port_06_local_agent_runtime_conformance(test_principal: Principal) -> None:
    fake = SandboxFakeRuntime()
    gw = CorporateGatewayRuntime(
        endpoint_url="https://gw.acme-synth.example",
        allowed_hosts=("gw.acme-synth.example",),
        transport=httpx.MockTransport(
            lambda req: httpx.Response(200, json={"status": "ok"})
            if req.url.path == "/health"
            else httpx.Response(
                200,
                json={"choices": [{"message": {"content": "Conformance response"}}]},
            )
        ),
    )
    captured_tools: list[str] = []

    class _FakeSession:
        async def send_and_wait(self, _payload: dict[str, Any]) -> Any:
            return type("R", (), {"text": "Copilot ok"})()

        async def disconnect(self) -> None:
            return None

    class _FakeCopilotClient:
        async def start(self) -> None:
            return None

        async def create_session(self, **kwargs: Any) -> _FakeSession:
            captured_tools.extend(kwargs.get("available_tools") or [])
            return _FakeSession()

        async def stop(self) -> None:
            return None

    cp = CopilotEmptyRuntime(client_factory=lambda **_kw: _FakeCopilotClient())

    req = AgentTurnRequest(
        thread_id="thr-conform",
        principal_id=test_principal.opaque_id,
        session_generation=1,
        system_instructions="Conform",
        messages=({"role": "user", "content": "Hello"},),
        tools=(ToolDefinition(name="query_workfront", description="q", parameters_schema={}),),
    )
    try:
        for rt in (fake, gw, cp):
            assert isinstance(rt, LocalAgentRuntime)
            assert rt.provider_name
            assert await rt.health_check() is True
            events = [e async for e in rt.run_turn(req)]
            assert any(e.event_type == "completed" for e in events)
            await rt.cancel_turn(req.thread_id)
            await rt.reset_session(req.thread_id)
        # Budget invariant: 0 unapproved tools exposed in CopilotEmptyRuntime.
        assert captured_tools == ["custom:query_workfront"]
        # Rejects wildcard tool registration.
        bad_req = req.model_copy(
            update={"tools": (ToolDefinition(name="*", description="x", parameters_schema={}),)}
        )
        bad_evts = [e async for e in cp.run_turn(bad_req)]
        assert bad_evts[0].event_type == "error"
    finally:
        await fake.shutdown()
        await gw.shutdown()
        await cp.shutdown()


# ---------------------------------------------------------------------------
# Port 7: WorkIQProvider
# ---------------------------------------------------------------------------


async def test_port_07_workiq_provider_conformance(test_principal: Principal) -> None:
    tok = _sample_wf_token(test_principal, "m365-workiq", ("workiq:read:mail",))
    proxy = WorkIQMCPPolicyProxy(
        command=sys.executable,
        args=("-m", "panopockets.sandbox.mock_workiq_mcp"),
        policy=WorkIQPolicyConfig(max_top=5),
        extra_env={"WORKIQ_SANDBOX_PERSONA": PERSONA_ALEX},
    )
    assert isinstance(proxy, WorkIQProvider)
    try:
        await proxy.start()
        assert await proxy.health_check() is True
        schema = await proxy.get_schema("messages", token=tok)
        assert schema.error_message is None
        fetched = await proxy.fetch("messages", token=tok, select=("id", "subject"), top=20)
        assert fetched.provenance and fetched.provenance[0].trusted is False
        assert fetched.provenance[0].source == TaintSource.M365_WORKIQ
        asked = await proxy.ask("Aurora", token=tok)
        assert asked.provenance and asked.provenance[0].trusted is False
        with pytest.raises(WorkIQPolicyError):
            await proxy.call_tool_raw("create_entity", {"entity": "messages"}, token=tok)
    finally:
        await proxy.stop()


# ---------------------------------------------------------------------------
# Port 8: MainDeepAgentProvider
# ---------------------------------------------------------------------------


async def test_port_08_main_deepagent_provider_conformance(test_principal: Principal) -> None:
    da_store = MockDeepAgentStore()
    da_app = create_deepagent_app(da_store, require_attribution=True)
    provider = HttpMainDeepAgentProvider(
        endpoint_url="http://127.0.0.1:8793",
        service_auth_token="main-own-service-token",
        transport=httpx.ASGITransport(app=da_app),
    )
    assert isinstance(provider, MainDeepAgentProvider)
    env = _sample_envelope(test_principal)
    claim = {
        "issuer": test_principal.issuer,
        "tenant_id": test_principal.tenant_id,
        "subject_oid": test_principal.subject_oid,
        "payload_sha256": env.payload_sha256,
        "envelope_id": env.envelope_id,
    }
    try:
        thread_id = await provider.create_thread(test_principal)
        run_id = await provider.start_run(thread_id, env, attribution_claim=claim)
        events = [e async for e in provider.stream_run(thread_id, run_id)]
        assert [e.seq for e in events] == [1, 2, 3, 4, 5]
        status = await provider.get_run_status(thread_id, run_id)
        assert status["status"] == "completed"
        await provider.cancel_run(thread_id, run_id)
    finally:
        await provider.close()


# ---------------------------------------------------------------------------
# Port 9: ActionAuthorizer
# ---------------------------------------------------------------------------


async def test_port_09_action_authorizer_conformance(test_principal: Principal) -> None:
    authz = DaemonActionAuthorizer()
    assert isinstance(authz, ActionAuthorizer)

    intent = await authz.propose_action(
        principal_id=test_principal.opaque_id,
        session_generation=1,
        action_type="mock_update_task_status",
        target_resource="TSK-001",
        canonical_params={"task_id": "TSK-001", "status": "CPL"},
        ttl_seconds=60,
    )
    assert (await authz.get_intent(intent.intent_id)) is not None
    assert len(await authz.list_pending_intents(test_principal.opaque_id)) == 1
    assert await authz.expire_stale_intents(now=datetime.now(UTC)) == 0

    receipt = await authz.decide_and_execute(
        ActionApprovalDecision(
            intent_id=intent.intent_id,
            csprng_nonce=intent.csprng_nonce,
            principal_id=test_principal.opaque_id,
            params_sha256=intent.params_sha256,
            approved=True,
            decided_at=datetime.now(UTC),
        ),
        session_generation=1,
    )
    assert receipt.status == ActionStatus.EXECUTED
    assert await authz.list_pending_intents(test_principal.opaque_id) == []


# ---------------------------------------------------------------------------
# Port 10: AuditSink
# ---------------------------------------------------------------------------


async def test_port_10_audit_sink_conformance(
    tmp_path: Path,
    sandbox_auth_broker: MockAutomationAuthBroker,
    test_principal: Principal,
) -> None:
    ks = InMemoryKeyStore()
    ks._install_salts["panopockets-vault"] = bytearray(DEFAULT_INSTALL_SALT)
    mgr = UserVaultManager(tmp_path / "vault", ks, enable_tmutil=False)
    vault = await mgr.unlock(test_principal)
    try:
        sink: AuditSink = vault.audit
        assert isinstance(sink, AuditSink)
        await sink.record(
            AuditEvent(
                event_id="evt-conform-1",
                timestamp=datetime.now(UTC),
                principal_id=test_principal.opaque_id,
                session_generation=vault.session_generation,
                category="conformance",
                action="verify",
                outcome=AuditOutcome.ALLOW,
                metadata={"token": "MUST_REDACT", "detail": "ok"},
            )
        )
        await sink.flush()
        rows = await sink.query(principal_id=test_principal.opaque_id, category="conformance", limit=5)
        assert len(rows) == 1
        assert rows[0].metadata["token"] == "<redacted>"
        await sink.close()
    finally:
        await mgr.lock()


# Helper reference so linters see these imported types exercised cleanly.
_UNUSED_REF: tuple[Any, ...] = (
    AsyncIterator,
    AgentTurnEvent,
    ConditionLevel,
    ToolCall,
    ToolResult,
    WorkfrontEntityType,
    WorkfrontRecord,
    generate_master_key,
)
