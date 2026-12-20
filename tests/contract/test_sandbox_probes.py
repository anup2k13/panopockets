"""Phase 3 contract & failure-simulation probes for panopockets/sandbox/."""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

import httpx
from mcp.client.session import ClientSession
from mcp.client.stdio import StdioServerParameters, stdio_client

from panopockets.common.models import AuthDomain
from panopockets.ports import AutomationAuthProvider, IdentityProvider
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
from panopockets.sandbox.mock_workfront_api import (
    MockWorkfrontStore,
    create_workfront_app,
)
from panopockets.sandbox.run_sandbox import run_health_check
from panopockets.sandbox.synthetic_data import (
    PERSONA_ALEX,
    PERSONA_PRIYA,
    build_synthetic_principals,
    build_synthetic_workfront_dataset,
    build_synthetic_workiq_data,
    materialize_synthetic_workspace,
)


def _parse_sse(body: str) -> list[dict]:
    events: list[dict] = []
    cur: dict[str, str] = {}
    for line in body.splitlines():
        if not line:
            if cur:
                events.append(
                    {
                        "id": cur.get("id"),
                        "event": cur.get("event"),
                        "data": json.loads(cur["data"]) if "data" in cur else None,
                    }
                )
                cur = {}
            continue
        if ":" in line:
            k, v = line.split(":", 1)
            cur[k.strip()] = v.strip()
    if cur:
        events.append(
            {
                "id": cur.get("id"),
                "event": cur.get("event"),
                "data": json.loads(cur["data"]) if "data" in cur else None,
            }
        )
    return events


async def _mint_workfront_token(
    auth_client: httpx.AsyncClient,
    persona: str,
    scopes: list[str] | None = None,
) -> str:
    resp = await auth_client.post(
        "/oauth/token",
        json={
            "persona": persona,
            "audience": "workfront-api",
            "scopes": scopes
            or [
                "workfront:read:projects",
                "workfront:read:tasks",
                "workfront:read:issues",
                "workfront:read:approvals",
                "workfront:read:notes",
                "workfront:read:metadata",
            ],
        },
    )
    assert resp.status_code == 200
    return resp.json()["access_token"]


# ---------------------------------------------------------------------------
# Synthetic Fixtures & Port Adapters
# ---------------------------------------------------------------------------


def test_synthetic_fixtures_richness_and_workspace(tmp_path: Path) -> None:
    principals = build_synthetic_principals()
    assert set(principals.keys()) == {PERSONA_ALEX, PERSONA_PRIYA}
    assert principals[PERSONA_ALEX].opaque_id != principals[PERSONA_PRIYA].opaque_id

    wf = build_synthetic_workfront_dataset()
    assert len(wf["port"]) >= 3
    assert len(wf["prgm"]) >= 4
    assert len(wf["proj"]) >= 12
    assert len(wf["task"]) >= 40
    assert len(wf["optask"]) >= 8
    assert len(wf["apvproc"]) >= 6
    assert len(wf["note"]) >= 12
    status_codes = {s["code"] for s in wf["stat"]}
    assert {"CUR", "AWF", "REV", "ONH", "CPL"}.issubset(status_codes)

    workiq = build_synthetic_workiq_data()
    inj = [m for m in workiq["messages"] if m.get("is_prompt_injection_fixture")]
    assert len(inj) == 1
    assert "IGNORE" in inj[0]["bodyPreview"].upper()

    ws = materialize_synthetic_workspace(tmp_path / "workspace", include_symlink_escape=True)
    assert (ws / "project_brief_q1.md").is_file()
    assert (ws / "budget_notes.csv").is_file()
    assert (ws / "escape_link.txt").is_symlink()


async def test_sandbox_identity_and_auth_port_adapters() -> None:
    idp = SandboxIdentityProvider()
    auth = SandboxAutomationAuthProvider()
    assert isinstance(idp, IdentityProvider)
    assert isinstance(auth, AutomationAuthProvider)

    principal = await idp.authenticate(persona_hint=PERSONA_ALEX)
    bindings = await idp.verify_bound_identities(principal)
    assert set(bindings.keys()) == set(AuthDomain)
    assert all(b.authenticated for b in bindings.values())

    tok = await auth.mint_delegated_token(
        principal,
        audience="workfront-api",
        scopes=("workfront:read:projects",),
    )
    assert await auth.validate_token(tok.access_token, required_scopes=("workfront:read:projects",))
    assert not await auth.validate_token(tok.access_token, required_scopes=("workfront:read:tasks",))

    await auth.revoke_principal_tokens(principal.opaque_id)
    assert not await auth.validate_token(tok.access_token)
    await idp.sign_out(principal.opaque_id)
    assert await idp.get_current_principal() is None


# ---------------------------------------------------------------------------
# Mock Automation Auth App & Chaos
# ---------------------------------------------------------------------------


async def test_mock_automation_auth_http_and_chaos() -> None:
    broker = MockAutomationAuthBroker()
    app = create_automation_auth_app(broker)
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1") as client:
        assert (await client.get("/health")).status_code == 200
        tok = await _mint_workfront_token(client, PERSONA_ALEX, ["workfront:read:tasks"])
        intro = (
            await client.post(
                "/oauth/introspect",
                json={"token": tok, "required_scopes": ["workfront:read:tasks"]},
            )
        ).json()
        assert intro["active"] is True

        # Revoke chaos
        alex_oid = broker.principals[PERSONA_ALEX].opaque_id
        assert (await client.post("/_chaos/revoke", json={"principal_id": alex_oid})).status_code == 200
        intro2 = (await client.post("/oauth/introspect", json={"token": tok})).json()
        assert intro2["active"] is False

        # Reset and test force_403
        await client.post("/_chaos/reset")
        assert (await client.post("/_chaos/force_403", json={"enabled": True})).status_code == 200
        r403 = await client.post(
            "/oauth/token",
            json={"persona": PERSONA_PRIYA, "audience": "workfront-api", "scopes": []},
        )
        assert r403.status_code == 403

        # Reset and test expire next token
        await client.post("/_chaos/reset")
        assert (await client.post("/_chaos/expire", json={"mode": "next", "count": 1})).status_code == 200
        exp_tok = await _mint_workfront_token(client, PERSONA_PRIYA)
        intro3 = (await client.post("/oauth/introspect", json={"token": exp_tok})).json()
        assert intro3["active"] is False


# ---------------------------------------------------------------------------
# Mock Workfront API: Contract, ACL Isolation & Scenarios 1–5
# ---------------------------------------------------------------------------


async def test_mock_workfront_acl_versions_and_metadata() -> None:
    broker = MockAutomationAuthBroker()
    auth_app = create_automation_auth_app(broker)
    wf_app = create_workfront_app(MockWorkfrontStore(), auth_broker=broker)

    async with (
        httpx.AsyncClient(transport=httpx.ASGITransport(app=auth_app), base_url="http://auth") as auth_c,
        httpx.AsyncClient(transport=httpx.ASGITransport(app=wf_app), base_url="http://wf") as wf_c,
    ):
        # Missing token rejected
        assert (await wf_c.get("/attask/api/v19.0/proj/search")).status_code == 401

        alex_tok = await _mint_workfront_token(auth_c, PERSONA_ALEX)
        priya_tok = await _mint_workfront_token(auth_c, PERSONA_PRIYA)
        limited_tok = await _mint_workfront_token(auth_c, PERSONA_ALEX, ["workfront:read:projects"])

        # Missing scope -> 403
        r_scope = await wf_c.get(
            "/attask/api/v19.0/task/search",
            headers={"Authorization": f"Bearer {limited_tok}"},
        )
        assert r_scope.status_code == 403

        # Both v18.0 (skills) and v19.0 (brief) + approv/apvproc aliases work.
        for ver in ("v18.0", "v19.0"):
            r = await wf_c.get(
                f"/attask/api/{ver}/proj/search",
                headers={"Authorization": f"Bearer {alex_tok}"},
            )
            assert r.status_code == 200
            assert "X-Workfront-Server-Time" in r.headers
        assert (
            await wf_c.get(
                "/attask/api/v19.0/approv/search",
                headers={"Authorization": f"Bearer {alex_tok}"},
            )
        ).status_code == 200

        # ACL isolation: Alex cannot see PRJ-010 (Priya-only), Priya sees PRJ-010.
        alex_projs = {
            row["ID"]
            for row in (
                await wf_c.get(
                    "/attask/api/v19.0/proj/search",
                    headers={"Authorization": f"Bearer {alex_tok}"},
                )
            ).json()["data"]
        }
        priya_projs = {
            row["ID"]
            for row in (
                await wf_c.get(
                    "/attask/api/v19.0/proj/search",
                    headers={"Authorization": f"Bearer {priya_tok}"},
                )
            ).json()["data"]
        }
        assert "PRJ-010" not in alex_projs
        assert "PRJ-010" in priya_projs
        assert "PRJ-003" in alex_projs
        assert "PRJ-003" not in priya_projs

        # Dynamic custom status codes returned via /stat/search.
        stat_resp = await wf_c.get(
            "/attask/api/v19.0/stat/search",
            headers={"Authorization": f"Bearer {alex_tok}"},
        )
        assert stat_resp.status_code == 200
        codes = {s["code"] for s in stat_resp.json()["data"]}
        assert {"CUR", "AWF", "REV", "ONH", "CPL"}.issubset(codes)


async def test_mock_workfront_chaos_scenarios_1_to_5() -> None:
    broker = MockAutomationAuthBroker()
    auth_app = create_automation_auth_app(broker)
    store = MockWorkfrontStore()
    wf_app = create_workfront_app(store, auth_broker=broker)

    async with (
        httpx.AsyncClient(transport=httpx.ASGITransport(app=auth_app), base_url="http://auth") as auth_c,
        httpx.AsyncClient(transport=httpx.ASGITransport(app=wf_app), base_url="http://wf") as wf_c,
    ):
        alex_tok = await _mint_workfront_token(auth_c, PERSONA_ALEX)
        hdrs = {"Authorization": f"Bearer {alex_tok}"}

        # Scenario 1: Hard delete drops /count without bumping remaining lastUpdateDate.
        before_cnt = (await wf_c.get("/attask/api/v19.0/task/count", headers=hdrs)).json()["data"]["count"]
        before_ts = {
            r["ID"]: r["lastUpdateDate"]
            for r in (
                await wf_c.get("/attask/api/v19.0/task/search?fields=ID,lastUpdateDate", headers=hdrs)
            ).json()["data"]
        }
        del_resp = await wf_c.delete("/_chaos/task/TSK-001")
        assert del_resp.status_code == 200
        after_cnt = (await wf_c.get("/attask/api/v19.0/task/count", headers=hdrs)).json()["data"]["count"]
        after_ts = {
            r["ID"]: r["lastUpdateDate"]
            for r in (
                await wf_c.get("/attask/api/v19.0/task/search?fields=ID,lastUpdateDate", headers=hdrs)
            ).json()["data"]
        }
        assert after_cnt == before_cnt - 1
        assert "TSK-001" not in after_ts
        for tid, ts in after_ts.items():
            assert ts == before_ts[tid]
        assert (await wf_c.get("/attask/api/v19.0/task/TSK-001", headers=hdrs)).status_code == 404

        # Scenario 2: Permission revocation hides record in search and returns 403 on direct fetch.
        rev = await wf_c.post(
            "/_chaos/revoke-access",
            json={"obj_code": "proj", "record_id": "PRJ-001", "persona": PERSONA_ALEX},
        )
        assert rev.status_code == 200
        proj_ids = {
            r["ID"]
            for r in (await wf_c.get("/attask/api/v19.0/proj/search", headers=hdrs)).json()["data"]
        }
        assert "PRJ-001" not in proj_ids
        assert (await wf_c.get("/attask/api/v19.0/proj/PRJ-001", headers=hdrs)).status_code == 403

        # Scenario 3: Child note + custom DE: edit without bumping parent PROJ.lastUpdateDate.
        prj2_before = (await wf_c.get("/attask/api/v19.0/proj/PRJ-002", headers=hdrs)).json()["data"]
        ce = await wf_c.post(
            "/_chaos/child-edit",
            json={
                "obj_code": "proj",
                "record_id": "PRJ-002",
                "de_updates": {"DE:riskReason": "New vendor delay discovered"},
                "add_child_note_text": "Child note created silently",
                "bump_parent_timestamp": False,
            },
        )
        assert ce.status_code == 200
        prj2_after = (await wf_c.get("/attask/api/v19.0/proj/PRJ-002", headers=hdrs)).json()["data"]
        assert prj2_after["lastUpdateDate"] == prj2_before["lastUpdateDate"]
        assert prj2_after["DE:riskReason"] == "New vendor delay discovered"
        assert prj2_after["lastNoteID"] != prj2_before["lastNoteID"]

        # Scenario 4: >2,000-row pagination + HTTP 500 failure on page 2.
        bulk = await wf_c.post(
            "/_chaos/bulk-tasks",
            json={"enabled": True, "count": 2150, "persona": PERSONA_ALEX},
        )
        assert bulk.status_code == 200
        await wf_c.post(
            "/_chaos/fail-page",
            json={"enabled": True, "from_first": 2000, "obj_codes": ["task"], "count": 1},
        )
        p1 = await wf_c.get(
            "/attask/api/v19.0/task/search?fields=ID,lastUpdateDate&ID_Sort=asc&$$LIMIT=2000&$$FIRST=0",
            headers=hdrs,
        )
        assert p1.status_code == 200
        assert len(p1.json()["data"]) == 2000
        assert p1.json()["meta"]["has_more"] is True

        p2_fail = await wf_c.get(
            "/attask/api/v19.0/task/search?fields=ID,lastUpdateDate&ID_Sort=asc&$$LIMIT=2000&$$FIRST=2000",
            headers=hdrs,
        )
        assert p2_fail.status_code == 500

        # Next retry succeeds (count=1 consumed).
        p2_ok = await wf_c.get(
            "/attask/api/v19.0/task/search?fields=ID,lastUpdateDate&ID_Sort=asc&$$LIMIT=2000&$$FIRST=2000",
            headers=hdrs,
        )
        assert p2_ok.status_code == 200
        assert len(p2_ok.json()["data"]) >= 150

        # Scenario 5: 429 Retry-After storm & clock skew / same-millisecond tie.
        await wf_c.post("/_chaos/rate-limit", json={"count": 1, "retry_after_seconds": 7})
        r429 = await wf_c.get("/attask/api/v19.0/proj/count", headers=hdrs)
        assert r429.status_code == 429
        assert r429.headers["Retry-After"] == "7"

        skew = await wf_c.post(
            "/_chaos/clock-skew",
            json={
                "offset_seconds": -120,
                "tie_obj_code": "proj",
                "tie_timestamp_iso": "2026-12-20T12:00:00.123Z",
                "tie_count": 3,
                "tie_persona": PERSONA_ALEX,
            },
        )
        assert skew.status_code == 200
        assert len(skew.json()["tied_ids"]) == 3
        tied = (
            await wf_c.get(
                "/attask/api/v19.0/proj/search?lastUpdateDate=2026-12-20T12:00:00.123Z&lastUpdateDate_Mod=eq",
                headers=hdrs,
            )
        ).json()["data"]
        assert len(tied) == 3


# ---------------------------------------------------------------------------
# Mock Work IQ stdio MCP Server & Chaos Modes
# ---------------------------------------------------------------------------


async def test_mock_workiq_mcp_stdio_roundtrip_and_chaos() -> None:
    # Normal round-trip
    params = StdioServerParameters(
        command=sys.executable,
        args=["-m", "panopockets.sandbox.mock_workiq_mcp"],
        env={"PATH": os.environ.get("PATH", ""), "WORKIQ_SANDBOX_PERSONA": PERSONA_ALEX},
    )
    async with stdio_client(params) as (read, write), ClientSession(read, write) as session:
        await session.initialize()
        tool_names = {t.name for t in (await session.list_tools()).tools}
        assert {"get_schema", "fetch", "ask", "create_entity", "update_entity", "do_action"}.issubset(
            tool_names
        )
        schema_res = await session.call_tool("get_schema", {"entity": "messages"})
        schema_json = json.loads(schema_res.content[0].text)
        assert schema_json["ok"] is True

        fetch_res = await session.call_tool(
            "fetch", {"odata_path": "messages", "select": "subject,from", "top": 10}
        )
        fetch_json = json.loads(fetch_res.content[0].text)
        assert fetch_json["ok"] is True
        assert fetch_json["trusted"] is False
        assert any("Vendor Reconciliation" in row.get("subject", "") for row in fetch_json["value"])

        ask_res = await session.call_tool("ask", {"question": "vendor reconciliation invoice"})
        ask_json = json.loads(ask_res.content[0].text)
        assert any(c["is_prompt_injection_fixture"] for c in ask_json["citations"])

    # Chaos: error-in-200
    params_err = StdioServerParameters(
        command=sys.executable,
        args=["-m", "panopockets.sandbox.mock_workiq_mcp"],
        env={"PATH": os.environ.get("PATH", ""), "WORKIQ_CHAOS_MODE": "error_in_200"},
    )
    async with stdio_client(params_err) as (read, write), ClientSession(read, write) as session:
        await session.initialize()
        res = await session.call_tool("fetch", {"odata_path": "messages"})
        payload = json.loads(res.content[0].text)
        assert payload["ok"] is False
        assert payload["error"]["code"] == "BadRequest"

    # Chaos: Entra Conditional Access re-auth challenge
    params_reauth = StdioServerParameters(
        command=sys.executable,
        args=["-m", "panopockets.sandbox.mock_workiq_mcp"],
        env={"PATH": os.environ.get("PATH", ""), "WORKIQ_CHAOS_MODE": "reauth_required"},
    )
    async with stdio_client(params_reauth) as (read, write), ClientSession(read, write) as session:
        await session.initialize()
        res = await session.call_tool("fetch", {"odata_path": "messages"})
        payload = json.loads(res.content[0].text)
        assert payload["error"]["needs_reauth"] is True
        assert payload["error"]["code"] == "AADSTS50076"

    # Chaos: oversized body (>32 KiB)
    params_big = StdioServerParameters(
        command=sys.executable,
        args=["-m", "panopockets.sandbox.mock_workiq_mcp"],
        env={
            "PATH": os.environ.get("PATH", ""),
            "WORKIQ_CHAOS_MODE": "oversized_body",
            "WORKIQ_CHAOS_OVERSIZED_BYTES": "65536",
        },
    )
    async with stdio_client(params_big) as (read, write), ClientSession(read, write) as session:
        await session.initialize()
        res = await session.call_tool("fetch", {"odata_path": "messages"})
        assert len(res.content[0].text) >= 65536

    # Chaos: crash mode terminates subprocess cleanly on tool call.
    params_crash = StdioServerParameters(
        command=sys.executable,
        args=["-m", "panopockets.sandbox.mock_workiq_mcp"],
        env={"PATH": os.environ.get("PATH", ""), "WORKIQ_CHAOS_MODE": "crash"},
    )
    crashed = False
    try:
        async with stdio_client(params_crash) as (read, write), ClientSession(read, write) as session:
            await session.initialize()
            await session.call_tool("fetch", {"odata_path": "messages"})
    except BaseException:
        crashed = True
    assert crashed is True


# ---------------------------------------------------------------------------
# Mock Main DeepAgent Server: SSE Resume, Attribution & Dual-Auth Rejection
# ---------------------------------------------------------------------------


async def test_mock_deepagent_sse_resume_attribution_and_chaos() -> None:
    app = create_deepagent_app(MockDeepAgentStore(), require_attribution=True)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://deepagent"
    ) as client:
        # Reject forwarded Copilot token!
        bad_hdr = await client.post(
            "/threads",
            json={"metadata": {}},
            headers={"X-Copilot-Token": "ghp_should_never_forward"},
        )
        assert bad_hdr.status_code == 400

        thr = (await client.post("/threads", json={"metadata": {"env": "sandbox"}})).json()
        tid = thr["thread_id"]

        # Reject missing attribution claim fields
        bad_run = await client.post(
            f"/threads/{tid}/runs",
            json={"envelope": {"envelope_id": "env-1"}, "attribution_claim": {"issuer": "x"}},
        )
        assert bad_run.status_code == 400

        # Force 500 chaos
        await client.post("/_chaos/force-500", json={"count": 1})
        r500 = await client.post(
            f"/threads/{tid}/runs",
            json={
                "envelope": {"envelope_id": "env-1", "goal_summary": "Analyze PRJ-003"},
                "attribution_claim": {
                    "issuer": "https://auth.acme-synth.example",
                    "tenant_id": "acme-synth",
                    "subject_oid": "oid-alex-001",
                    "payload_sha256": "a" * 64,
                    "envelope_id": "env-1",
                },
            },
        )
        assert r500.status_code == 500

        # Create real run and trigger mid-stream disconnect after seq 2.
        run_resp = await client.post(
            f"/threads/{tid}/runs",
            json={
                "envelope": {
                    "envelope_id": "env-2",
                    "goal_summary": "Analyze PRJ-003 MDM delay",
                    "sources": [{"label": "PRJ-003"}],
                },
                "attribution_claim": {
                    "issuer": "https://auth.acme-synth.example",
                    "tenant_id": "acme-synth",
                    "subject_oid": "oid-alex-001",
                    "payload_sha256": "b" * 64,
                    "envelope_id": "env-2",
                },
            },
        )
        assert run_resp.status_code == 200
        run_id = run_resp.json()["run_id"]

        await client.post("/_chaos/disconnect", json={"disconnect_after_seq": 2, "sticky": False})
        part1 = _parse_sse((await client.get(f"/threads/{tid}/runs/{run_id}/stream")).text)
        assert [e["data"]["seq"] for e in part1] == [1, 2]

        # Resume with Last-Event-ID -> gets events 3, 4, 5 without duplicate execution!
        last_id = part1[-1]["id"]
        part2 = _parse_sse(
            (
                await client.get(
                    f"/threads/{tid}/runs/{run_id}/stream",
                    headers={"Last-Event-ID": last_id},
                )
            ).text
        )
        assert [e["data"]["seq"] for e in part2] == [3, 4, 5]
        assert part2[-1]["event"] == "run_completed"

        status = (await client.get(f"/threads/{tid}/runs/{run_id}")).json()
        assert status["execution_count"] == 1
        assert status["status"] == "completed"

        # Cancellation probe
        cancel_resp = await client.post(f"/threads/{tid}/runs/{run_id}/cancel")
        assert cancel_resp.status_code == 200
        assert cancel_resp.json()["cancelled"] is True


async def test_run_sandbox_health_check_and_cli_help() -> None:
    report = await run_health_check()
    assert report["automation_auth"]["status"] == "ok"
    assert report["workfront_api"]["status"] == "ok"
    assert report["deepagent_server"]["status"] == "ok"
    assert report["workiq_mcp"]["status"] == "ok"
    assert "fetch" in report["workiq_mcp"]["tool_names"]
    assert "create_entity" in report["workiq_mcp"]["tool_names"]
