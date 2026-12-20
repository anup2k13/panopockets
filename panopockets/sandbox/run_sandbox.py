"""One-command launcher (`panopockets-sandbox`) for all synthetic PanoPockets mock services."""

from __future__ import annotations

import argparse
import asyncio
import json
import signal
import sys
from typing import Any

import httpx
import uvicorn

from panopockets.sandbox.mock_automation_auth import (
    MockAutomationAuthBroker,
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
from panopockets.sandbox.mock_workiq_mcp import build_mock_workiq_server

ALLOWED_LOOPBACK_HOSTS: frozenset[str] = frozenset({"127.0.0.1", "localhost", "::1"})


def build_sandbox_apps() -> tuple[Any, Any, Any, MockAutomationAuthBroker]:
    """Instantiate Automation Auth, Workfront, and DeepAgent ASGI apps sharing auth state."""
    broker = MockAutomationAuthBroker()
    wf_store = MockWorkfrontStore()
    da_store = MockDeepAgentStore()
    auth_app = create_automation_auth_app(broker)
    workfront_app = create_workfront_app(wf_store, auth_broker=broker)
    deepagent_app = create_deepagent_app(da_store)
    return auth_app, workfront_app, deepagent_app, broker


async def run_health_check() -> dict[str, Any]:
    """Run in-process ASGI health probes plus Work IQ MCP server construction check."""
    auth_app, wf_app, da_app, _ = build_sandbox_apps()
    results: dict[str, Any] = {}
    for name, app in (
        ("automation_auth", auth_app),
        ("workfront_api", wf_app),
        ("deepagent_server", da_app),
    ):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1") as client:
            resp = await client.get("/health")
            resp.raise_for_status()
            results[name] = resp.json()

    mcp_server = build_mock_workiq_server()
    tools = await mcp_server.list_tools()
    results["workiq_mcp"] = {
        "status": "ok",
        "transport": "stdio",
        "tool_names": sorted(t.name for t in tools),
    }
    return results


async def _serve_all(
    *,
    host: str,
    auth_port: int,
    workfront_port: int,
    deepagent_port: int,
) -> None:
    if host not in ALLOWED_LOOPBACK_HOSTS:
        raise ValueError(f"Sandbox permits loopback hosts only (got {host!r})")

    auth_app, wf_app, da_app, _ = build_sandbox_apps()
    servers = [
        uvicorn.Server(uvicorn.Config(auth_app, host=host, port=auth_port, log_level="info")),
        uvicorn.Server(uvicorn.Config(wf_app, host=host, port=workfront_port, log_level="info")),
        uvicorn.Server(uvicorn.Config(da_app, host=host, port=deepagent_port, log_level="info")),
    ]

    loop = asyncio.get_running_loop()

    def _trigger_shutdown() -> None:
        for srv in servers:
            srv.should_exit = True

    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, _trigger_shutdown)
        except NotImplementedError:  # pragma: no cover - Windows fallback
            signal.signal(sig, lambda *_: _trigger_shutdown())

    print(
        json.dumps(
            {
                "status": "starting",
                "automation_auth": f"http://{host}:{auth_port}",
                "workfront_api": f"http://{host}:{workfront_port}",
                "deepagent_server": f"http://{host}:{deepagent_port}",
                "workiq_mcp": "stdio via `python -m panopockets.sandbox.mock_workiq_mcp`",
            },
            indent=2,
        ),
        flush=True,
    )
    await asyncio.gather(*(srv.serve() for srv in servers))


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="panopockets-sandbox",
        description="Launch PanoPockets synthetic contract & failure-simulation sandbox.",
    )
    parser.add_argument("--host", default="127.0.0.1", help="Loopback bind host (default: 127.0.0.1)")
    parser.add_argument("--auth-port", type=int, default=8791)
    parser.add_argument("--workfront-port", type=int, default=8792)
    parser.add_argument("--deepagent-port", type=int, default=8793)
    parser.add_argument(
        "--check",
        action="store_true",
        help="Run in-process ASGI + Work IQ MCP health probe and exit.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.check:
        report = asyncio.run(run_health_check())
        print(json.dumps({"status": "healthy", "services": report}, indent=2))
        return 0
    if args.host not in ALLOWED_LOOPBACK_HOSTS:
        print(
            f"error: panopockets-sandbox permits loopback hosts only (got {args.host!r})",
            file=sys.stderr,
        )
        return 2
    asyncio.run(
        _serve_all(
            host=args.host,
            auth_port=args.auth_port,
            workfront_port=args.workfront_port,
            deepagent_port=args.deepagent_port,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
