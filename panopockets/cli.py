"""panopockets user CLI: daemon, status, chat, sync, and OS service installation."""

from __future__ import annotations

import json
import os
import sys
import urllib.parse
from pathlib import Path
from typing import Annotated, Any

import httpx
import typer

from panopockets.common.tls import inject_corporate_tls
from panopockets.daemon.app import DEFAULT_SOCKET_PATH, LOOPBACK_HOSTS, run_daemon

app = typer.Typer(
    name="panopockets",
    help="PanoPockets always-on enterprise personal assistant CLI.",
    no_args_is_help=True,
)
service_app = typer.Typer(help="Install or remove OS auto-start service templates.")
app.add_typer(service_app, name="service")

DEFAULT_DAEMON_URL = "http://127.0.0.1:8765"
_REPO_ROOT = Path(__file__).resolve().parents[1]
_TEMPLATES_DIR = _REPO_ROOT / "desktop" / "service_templates"


def _read_ipc_token(*, token_stdin: bool) -> str:
    if token_stdin:
        tok = sys.stdin.readline().strip()
        if not tok:
            typer.echo("error: --token-stdin provided an empty token", err=True)
            raise typer.Exit(code=2)
        return tok
    tok = os.environ.get("PANOPOCKETS_IPC_TOKEN", "").strip()
    if not tok:
        typer.echo(
            "error: set PANOPOCKETS_IPC_TOKEN in environment or pass --token-stdin",
            err=True,
        )
        raise typer.Exit(code=2)
    return tok


def _validate_loopback_base_url(url: str) -> str:
    parsed = httpx.URL(url)
    if parsed.scheme not in {"http", "https"}:
        typer.echo(f"error: unsupported daemon URL scheme {parsed.scheme!r}", err=True)
        raise typer.Exit(code=2)
    if (parsed.host or "").lower() not in LOOPBACK_HOSTS:
        typer.echo(f"error: daemon URL must target loopback (got {parsed.host!r})", err=True)
        raise typer.Exit(code=2)
    if parsed.query:
        typer.echo("error: daemon URL must not include query parameters", err=True)
        raise typer.Exit(code=2)
    return url.rstrip("/")


def _daemon_request(
    method: str,
    path: str,
    *,
    daemon_url: str,
    uds: Path | None,
    token: str,
    json_body: dict[str, Any] | None = None,
) -> dict[str, Any]:
    inject_corporate_tls()
    headers = {
        "Authorization": f"Bearer {token}",
        "Accept": "application/json",
    }
    if uds is not None:
        transport = httpx.HTTPTransport(uds=str(uds.expanduser()))
        client = httpx.Client(transport=transport, base_url="http://localhost", timeout=10.0)
    else:
        base_url = _validate_loopback_base_url(daemon_url)
        client = httpx.Client(base_url=base_url, timeout=10.0)
    with client:
        resp = client.request(method, path, headers=headers, json=json_body)
        if resp.status_code >= 400:
            typer.echo(f"error: HTTP {resp.status_code}: {resp.text}", err=True)
            raise typer.Exit(code=1)
        return dict(resp.json())


@app.command("daemon")
def cmd_daemon(
    action: Annotated[
        str | None,
        typer.Argument(help="Optional 'run' action for OS service templates"),
    ] = None,
    host: str = typer.Option("127.0.0.1", help="Loopback bind host (127.0.0.1, localhost, ::1)"),
    port: int = typer.Option(8765, help="Loopback bind port"),
    uds: Annotated[
        Path | None,
        typer.Option(
            help="Unix Domain Socket path (0600 perms)",
            envvar="PANOPOCKETS_DAEMON_SOCKET",
        ),
    ] = None,
    token_stdin: bool = typer.Option(
        False,
        "--token-stdin",
        help="Read per-boot IPC bearer token from stdin (never CLI args)",
    ),
    lock_path: Annotated[
        Path | None,
        typer.Option(
            help="Override single-instance lockfile path",
            envvar="PANOPOCKETS_LOCK_PATH",
        ),
    ] = None,
    service: Annotated[
        str | None,
        typer.Option(
            "--service",
            help="OS service manager mode (launchd, systemd, windows-task)",
            envvar="PANOPOCKETS_SERVICE_MODE",
        ),
    ] = None,
) -> None:
    """Run the locked single-worker PanoPockets local daemon."""
    if action is not None and action != "run":
        typer.echo(f"error: unknown daemon action {action!r} (expected 'run' or omit)", err=True)
        raise typer.Exit(code=2)
    if service is not None and service not in {"launchd", "systemd", "windows-task"}:
        typer.echo(f"error: unsupported --service value: {service!r}", err=True)
        raise typer.Exit(code=2)
    effective_uds = uds
    if (
        effective_uds is None
        and sys.platform != "win32"
        and os.environ.get("PANOPOCKETS_UDS_ENABLED", "").strip().lower() in {"1", "true", "yes"}
    ):
        effective_uds = DEFAULT_SOCKET_PATH
    if effective_uds is None and host.lower() not in LOOPBACK_HOSTS:
        typer.echo(f"error: non-loopback host forbidden: {host!r}", err=True)
        raise typer.Exit(code=2)
    token: str | None = None
    if token_stdin:
        token = _read_ipc_token(token_stdin=True)
    run_daemon(host=host, port=port, uds=effective_uds, ipc_token=token, lock_path=lock_path)


@app.command("status")
def cmd_status(
    daemon_url: str = typer.Option(DEFAULT_DAEMON_URL, envvar="PANOPOCKETS_DAEMON_URL"),
    uds: Annotated[
        Path | None,
        typer.Option(envvar="PANOPOCKETS_DAEMON_SOCKET"),
    ] = None,
    token_stdin: bool = typer.Option(False, "--token-stdin"),
    as_json: bool = typer.Option(False, "--json"),
) -> None:
    """Query live daemon health, bundle lease status, freshness, and alert count."""
    token = _read_ipc_token(token_stdin=token_stdin)
    data = _daemon_request("GET", "/api/v1/status", daemon_url=daemon_url, uds=uds, token=token)
    if as_json:
        typer.echo(json.dumps(data, indent=2))
        return
    typer.echo(f"State:              {data.get('state')}")
    typer.echo(f"Generation:         {data.get('session_generation')}")
    typer.echo(f"Last Verified Sync: {data.get('last_verified_sync_at')}")
    typer.echo(f"Upstream Freshness: {data.get('upstream_freshness')}")
    typer.echo(f"Unread Alerts:      {data.get('unread_alerts')}")
    typer.echo(f"Read-Only Offline:  {data.get('read_only_offline')}")


@app.command("chat")
def cmd_chat(
    message: str = typer.Argument(..., help="Message to send to the assistant"),
    thread_id: str = typer.Option("cli-default", "--thread-id"),
    daemon_url: str = typer.Option(DEFAULT_DAEMON_URL, envvar="PANOPOCKETS_DAEMON_URL"),
    uds: Annotated[
        Path | None,
        typer.Option(envvar="PANOPOCKETS_DAEMON_SOCKET"),
    ] = None,
    token_stdin: bool = typer.Option(False, "--token-stdin"),
) -> None:
    """Send a chat turn to the authenticated daemon."""
    token = _read_ipc_token(token_stdin=token_stdin)
    encoded_thread_id = urllib.parse.quote(thread_id, safe="")
    data = _daemon_request(
        "POST",
        f"/api/v1/threads/{encoded_thread_id}/messages",
        daemon_url=daemon_url,
        uds=uds,
        token=token,
        json_body={"text": message, "attachment_ids": []},
    )
    typer.echo(json.dumps(data, indent=2))


@app.command("sync")
def cmd_sync(
    daemon_url: str = typer.Option(DEFAULT_DAEMON_URL, envvar="PANOPOCKETS_DAEMON_URL"),
    uds: Annotated[
        Path | None,
        typer.Option(envvar="PANOPOCKETS_DAEMON_SOCKET"),
    ] = None,
    token_stdin: bool = typer.Option(False, "--token-stdin"),
) -> None:
    """Trigger an immediate coalesced Workfront sync tick."""
    token = _read_ipc_token(token_stdin=token_stdin)
    data = _daemon_request(
        "POST",
        "/api/v1/sync/trigger",
        daemon_url=daemon_url,
        uds=uds,
        token=token,
        json_body={},
    )
    typer.echo(json.dumps(data, indent=2))


def _resolve_service_template(target_dir: Path | None) -> tuple[Path, Path]:
    if sys.platform == "darwin":
        src = _TEMPLATES_DIR / "com.panopockets.daemon.plist"
        dest_dir = target_dir or (Path.home() / "Library" / "LaunchAgents")
        return src, dest_dir / src.name
    if sys.platform == "win32":
        src = _TEMPLATES_DIR / "panopockets-task.xml"
        dest_dir = target_dir or (Path.home() / ".panopockets" / "service")
        return src, dest_dir / src.name
    src = _TEMPLATES_DIR / "panopockets.service"
    dest_dir = target_dir or (Path.home() / ".config" / "systemd" / "user")
    return src, dest_dir / src.name


@service_app.command("install")
def cmd_service_install(
    target_dir: Annotated[Path | None, typer.Option("--target-dir")] = None,
    dry_run: bool = typer.Option(False, "--dry-run"),
) -> None:
    """Install the OS auto-start service template for PanoPockets (zero embedded secrets)."""
    src, dest = _resolve_service_template(target_dir)
    if not src.is_file():
        typer.echo(f"error: service template not found: {src}", err=True)
        raise typer.Exit(code=1)
    if dry_run:
        typer.echo(f"[dry-run] Would install {src} -> {dest}")
        return
    dest.parent.mkdir(parents=True, exist_ok=True)
    rendered = src.read_text(encoding="utf-8")
    bin_path = str(Path(sys.executable).with_name("panopockets"))
    home_dir = str(Path.home())
    working_dir = str(Path.home() / ".panopockets")
    rendered = (
        rendered.replace("__PANOPOCKETS_BIN__", bin_path)
        .replace("__PANOPOCKETS_EXE__", bin_path)
        .replace("__HOME_DIR__", home_dir)
        .replace("__WORKING_DIR__", working_dir)
    )
    dest.write_text(rendered, encoding="utf-8")
    typer.echo(f"Installed service template: {dest}")


@service_app.command("uninstall")
def cmd_service_uninstall(
    target_dir: Annotated[Path | None, typer.Option("--target-dir")] = None,
    dry_run: bool = typer.Option(False, "--dry-run"),
) -> None:
    """Remove the installed OS auto-start service template."""
    _src, dest = _resolve_service_template(target_dir)
    if dry_run:
        typer.echo(f"[dry-run] Would remove {dest}")
        return
    if dest.exists():
        dest.unlink()
        typer.echo(f"Removed service template: {dest}")
    else:
        typer.echo(f"Service template not installed: {dest}")


def main() -> None:
    app()


if __name__ == "__main__":
    main()
