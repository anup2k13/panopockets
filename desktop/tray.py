"""Lightweight macOS Menu Bar / Windows System Tray companion for PanoPockets.

Communicates strictly with the local authenticated PanoPockets daemon IPC:
- Packaged mode: Unix Domain Socket (``~/.panopockets/run/daemon.sock``, ``0600``)
  on macOS/Linux (Windows upgrade path: user-ACL Named Pipe).
- Development mode: Loopback-only HTTP (``127.0.0.1`` / ``localhost`` / ``::1``).

Security invariants (docs/PLAN.md §3.4):
- IPC bearer token is supplied via ``--token-stdin`` or ``PANOPOCKETS_IPC_TOKEN``
  environment variable — never via CLI arguments and never persisted to disk.
- IPC bearer token is never logged, printed, or embedded in opened UI URLs.
- Non-loopback daemon or UI URLs are rejected unconditionally.
- Gracefully falls back to headless/CI mode when GUI tray libraries (``rumps``,
  ``pystray``, ``Pillow``) or a display server are unavailable.
"""

from __future__ import annotations

import argparse
import dataclasses
import http.client
import json
import os
import signal
import socket
import sys
import threading
import time
import urllib.parse
import webbrowser
from collections.abc import Callable
from pathlib import Path
from typing import Any, Protocol

DEFAULT_SOCKET_PATH = Path.home() / ".panopockets" / "run" / "daemon.sock"
DEFAULT_DAEMON_URL = "http://127.0.0.1:8765"
DEFAULT_UI_URL = "http://127.0.0.1:5173"
DEFAULT_POLL_INTERVAL_SECONDS = 15.0
MAX_RESPONSE_BYTES = 1024 * 1024  # 1 MiB safety cap

# Documented daemon IPC API paths (Phase 6 contract).
PATH_STATUS = "/api/v1/status"
PATH_UNREAD_ALERTS = "/api/v1/alerts?unread=true"
PATH_LOCK = "/api/v1/session/lock"
PATH_SIGN_OUT = "/api/v1/session/sign-out"

LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})


class IPCError(RuntimeError):
    """Raised when daemon IPC communication fails or violates security policy."""


@dataclasses.dataclass(frozen=True)
class TraySnapshot:
    """Normalized status snapshot rendered by all tray backends."""

    daemon_state: str  # "online" | "read_only_offline" | "locked" | "signed_out" | "unreachable" | "unauthorized"
    summary: str
    last_verified_sync: str
    upstream_freshness: str
    unread_alerts: int
    bundle_version: int | None = None
    principal_label: str | None = None
    offline_reason: str | None = None
    checked_at_epoch: float = dataclasses.field(default_factory=time.time)
    error: str | None = None

    def short_badge(self) -> str:
        """Compact label suitable for macOS menu bar text."""
        if self.daemon_state == "unreachable":
            return "PP×"
        if self.daemon_state == "unauthorized":
            return "PP!"
        if self.daemon_state == "read_only_offline":
            return "PP (RO)"
        if self.daemon_state in {"locked", "signed_out"}:
            return "PP 🔒"
        if self.unread_alerts > 0:
            return f"PP ({self.unread_alerts})"
        return "PP"

    def to_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)


def validate_loopback_url(url: str, *, label: str) -> urllib.parse.SplitResult:
    """Validate that a URL uses http/https and targets a strict loopback host."""
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme not in {"http", "https"}:
        raise IPCError(f"{label} must use http or https scheme (got {parsed.scheme!r})")
    host = (parsed.hostname or "").lower()
    if host not in LOOPBACK_HOSTS:
        raise IPCError(
            f"{label} must target a loopback host ({sorted(LOOPBACK_HOSTS)}); got {host!r}"
        )
    if parsed.username or parsed.password:
        raise IPCError(f"{label} must not embed credentials")
    if parsed.query or parsed.fragment:
        # Prevents accidentally passing bearer tokens in query strings.
        raise IPCError(f"{label} must not contain query parameters or fragments")
    return parsed


def _load_ipc_token(*, from_stdin: bool) -> str | None:
    """Read the IPC bearer token from stdin or environment (never CLI args)."""
    if from_stdin:
        token = sys.stdin.readline().strip()
        if not token:
            raise IPCError("--token-stdin specified, but stdin provided an empty token")
        return token
    env_token = os.environ.get("PANOPOCKETS_IPC_TOKEN", "").strip()
    return env_token or None


class _UnixHTTPConnection(http.client.HTTPConnection):
    """Minimal stdlib HTTP/1.1 connection over an AF_UNIX stream socket."""

    def __init__(self, socket_path: Path, timeout: float = 5.0) -> None:
        super().__init__(host="localhost", timeout=timeout)
        self._socket_path = str(socket_path)

    def connect(self) -> None:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        sock.connect(self._socket_path)
        self.sock = sock


class DaemonIPCClient:
    """Authenticated client for the local PanoPockets daemon IPC."""

    def __init__(
        self,
        *,
        socket_path: Path | None = None,
        daemon_url: str | None = None,
        token: str | None = None,
        timeout: float = 5.0,
    ) -> None:
        self._token = token
        self._timeout = timeout
        self._socket_path = socket_path
        self._daemon_url_parts: urllib.parse.SplitResult | None = None

        if daemon_url is not None:
            self._daemon_url_parts = validate_loopback_url(
                daemon_url, label="PANOPOCKETS_DAEMON_URL"
            )

    @classmethod
    def from_environment(cls, *, token: str | None = None) -> DaemonIPCClient:
        """Resolve transport preferring an existing UDS socket, else loopback HTTP."""
        env_socket = os.environ.get("PANOPOCKETS_DAEMON_SOCKET", "").strip()
        env_url = os.environ.get("PANOPOCKETS_DAEMON_URL", "").strip()

        if env_socket:
            sock_path = Path(env_socket).expanduser()
            return cls(socket_path=sock_path, token=token)

        if env_url:
            return cls(daemon_url=env_url, token=token)

        if hasattr(socket, "AF_UNIX") and DEFAULT_SOCKET_PATH.exists():
            return cls(socket_path=DEFAULT_SOCKET_PATH, token=token)

        return cls(daemon_url=DEFAULT_DAEMON_URL, token=token)

    @property
    def transport_label(self) -> str:
        if self._socket_path is not None:
            return f"unix:{self._socket_path}"
        assert self._daemon_url_parts is not None
        return urllib.parse.urlunsplit(self._daemon_url_parts)

    def _build_headers(self) -> dict[str, str]:
        headers = {
            "Accept": "application/json",
            "X-PanoPockets-Client": "tray",
            "Connection": "close",
        }
        if self._socket_path is not None:
            headers["Host"] = "localhost"
        elif self._daemon_url_parts is not None:
            headers["Host"] = self._daemon_url_parts.netloc
        if self._token:
            headers["Authorization"] = f"Bearer {self._token}"
        return headers

    def _request_json(
        self, method: str, path: str, *, payload: dict[str, Any] | None = None
    ) -> tuple[int, dict[str, Any]]:
        headers = self._build_headers()
        body: bytes | None = None
        if payload is not None:
            body = json.dumps(payload).encode("utf-8")
            headers["Content-Type"] = "application/json"

        conn: http.client.HTTPConnection
        if self._socket_path is not None:
            if not hasattr(socket, "AF_UNIX"):
                raise IPCError("Unix Domain Sockets are not supported on this platform")
            conn = _UnixHTTPConnection(self._socket_path, timeout=self._timeout)
        else:
            assert self._daemon_url_parts is not None
            host = self._daemon_url_parts.hostname or "127.0.0.1"
            port = self._daemon_url_parts.port
            if self._daemon_url_parts.scheme == "https":
                conn = http.client.HTTPSConnection(
                    host, port=port or 443, timeout=self._timeout
                )
            else:
                conn = http.client.HTTPConnection(
                    host, port=port or 80, timeout=self._timeout
                )

        try:
            full_path = path
            if self._daemon_url_parts is not None and self._daemon_url_parts.path:
                prefix = self._daemon_url_parts.path.rstrip("/")
                full_path = f"{prefix}{path}"
            conn.request(method, full_path, body=body, headers=headers)
            resp = conn.getresponse()
            raw = resp.read(MAX_RESPONSE_BYTES + 1)
            if len(raw) > MAX_RESPONSE_BYTES:
                raise IPCError(f"Daemon response exceeded {MAX_RESPONSE_BYTES} bytes")
            text = raw.decode("utf-8", errors="replace").strip()
            if not text:
                return resp.status, {}
            try:
                data = json.loads(text)
            except json.JSONDecodeError:
                return resp.status, {"raw": text[:256]}
            if isinstance(data, dict):
                return resp.status, data
            return resp.status, {"items": data}
        finally:
            conn.close()

    def fetch_snapshot(self) -> TraySnapshot:
        """Query daemon health, freshness, and unread alert count."""
        try:
            status_code, data = self._request_json("GET", PATH_STATUS)
        except (OSError, IPCError, http.client.HTTPException) as exc:
            return TraySnapshot(
                daemon_state="unreachable",
                summary="Daemon unreachable",
                last_verified_sync="Unavailable",
                upstream_freshness="Unknown",
                unread_alerts=0,
                error=str(exc),
            )

        if status_code in {401, 403}:
            return TraySnapshot(
                daemon_state="unauthorized",
                summary="IPC authentication rejected",
                last_verified_sync="Unavailable",
                upstream_freshness="Unknown",
                unread_alerts=0,
                error=f"HTTP {status_code}",
            )

        if status_code >= 400:
            return TraySnapshot(
                daemon_state="unreachable",
                summary=f"Daemon error (HTTP {status_code})",
                last_verified_sync="Unavailable",
                upstream_freshness="Unknown",
                unread_alerts=0,
                error=str(data.get("detail") or f"HTTP {status_code}"),
            )

        state = _normalize_daemon_state(data)
        sync_info = data.get("sync") if isinstance(data.get("sync"), dict) else {}
        bundle_info = data.get("bundle") if isinstance(data.get("bundle"), dict) else {}
        session_info = data.get("session") if isinstance(data.get("session"), dict) else {}

        last_verified = str(
            data.get("last_verified_sync_at")
            or sync_info.get("last_verified_sync_at")
            or data.get("last_verified_sync")
            or "Not yet synced"
        )
        upstream_freshness = str(
            data.get("upstream_freshness")
            or sync_info.get("upstream_freshness")
            or "Unknown"
        )

        unread_raw = data.get("unread_alerts", data.get("unread_alert_count"))
        if unread_raw is None:
            unread_alerts = self._fetch_unread_alert_count()
        else:
            unread_alerts = _safe_int(unread_raw)

        bundle_version = bundle_info.get("bundle_version", data.get("bundle_version"))
        if bundle_version is not None:
            bundle_version = _safe_int(bundle_version)

        principal_label = session_info.get("principal_label") or data.get(
            "principal_label"
        )
        offline_reason = bundle_info.get("offline_reason") or data.get("offline_reason")

        summary_map = {
            "online": "Connected & monitoring",
            "read_only_offline": "Read-Only Offline (grace lease expired)",
            "locked": "Vault locked",
            "signed_out": "Signed out",
        }
        return TraySnapshot(
            daemon_state=state,
            summary=summary_map.get(state, state),
            last_verified_sync=last_verified,
            upstream_freshness=upstream_freshness,
            unread_alerts=unread_alerts,
            bundle_version=bundle_version,
            principal_label=str(principal_label) if principal_label else None,
            offline_reason=str(offline_reason) if offline_reason else None,
        )

    def _fetch_unread_alert_count(self) -> int:
        try:
            code, payload = self._request_json("GET", PATH_UNREAD_ALERTS)
        except (OSError, IPCError, http.client.HTTPException):
            return 0
        if code >= 400:
            return 0
        if "count" in payload:
            return _safe_int(payload["count"])
        items = payload.get("alerts") or payload.get("items")
        if isinstance(items, list):
            return len(items)
        return 0

    def trigger_lock(self) -> tuple[bool, str]:
        """Request vault lock (closes :memory: FTS5 and evicts derived keys)."""
        return self._trigger_session_action(PATH_LOCK, "Vault locked")

    def trigger_sign_out(self) -> tuple[bool, str]:
        """Request full sign-out (generation bump, child terminate, ephemeral wipe)."""
        return self._trigger_session_action(PATH_SIGN_OUT, "Signed out cleanly")

    def _trigger_session_action(self, path: str, ok_msg: str) -> tuple[bool, str]:
        try:
            code, data = self._request_json("POST", path, payload={})
        except (OSError, IPCError, http.client.HTTPException) as exc:
            return False, f"Failed: {exc}"
        if 200 <= code < 300:
            return True, ok_msg
        detail = data.get("detail") or f"HTTP {code}"
        return False, f"Rejected: {detail}"


def _normalize_daemon_state(data: dict[str, Any]) -> str:
    raw_state = str(data.get("state") or data.get("status") or "online").lower()
    if data.get("read_only_offline") or raw_state in {
        "read_only_offline",
        "offline_read_only",
        "degraded_offline",
    }:
        return "read_only_offline"
    if data.get("locked") or raw_state == "locked":
        return "locked"
    if data.get("signed_out") or raw_state in {"signed_out", "unauthenticated"}:
        return "signed_out"
    return "online"


def _safe_int(value: Any) -> int:
    try:
        return max(0, int(value))
    except (TypeError, ValueError):
        return 0


def open_ui(ui_url: str) -> tuple[bool, str]:
    """Open the locked desktop UI after validating strict loopback origin."""
    try:
        parts = validate_loopback_url(ui_url, label="PANOPOCKETS_UI_URL")
    except IPCError as exc:
        return False, str(exc)
    safe_url = urllib.parse.urlunsplit(parts)
    opened = webbrowser.open(safe_url, new=2)
    if not opened:
        return False, f"No browser handler available to open {safe_url}"
    return True, f"Opened {safe_url}"


class TrayAppController:
    """Shared controller decoupling daemon polling/actions from GUI toolkits."""

    def __init__(
        self,
        client: DaemonIPCClient,
        ui_url: str,
        poll_interval: float = DEFAULT_POLL_INTERVAL_SECONDS,
    ) -> None:
        self.client = client
        self.ui_url = ui_url
        self.poll_interval = max(2.0, poll_interval)
        self._lock = threading.Lock()
        self._snapshot = TraySnapshot(
            daemon_state="unreachable",
            summary="Starting…",
            last_verified_sync="Checking…",
            upstream_freshness="Checking…",
            unread_alerts=0,
        )

    def refresh(self) -> TraySnapshot:
        snap = self.client.fetch_snapshot()
        with self._lock:
            self._snapshot = snap
        return snap

    def current_snapshot(self) -> TraySnapshot:
        with self._lock:
            return self._snapshot

    def open_ui(self) -> tuple[bool, str]:
        return open_ui(self.ui_url)

    def lock(self) -> tuple[bool, str]:
        result = self.client.trigger_lock()
        self.refresh()
        return result

    def sign_out(self) -> tuple[bool, str]:
        result = self.client.trigger_sign_out()
        self.refresh()
        return result


class TrayBackend(Protocol):
    """Pluggable presentation backend for macOS, Windows/Linux, or headless CI."""

    name: str

    def run(self, stop_event: threading.Event) -> int: ...


class HeadlessTrayBackend:
    """CI/headless backend printing structured status snapshots without GUI deps."""

    name = "headless"

    def __init__(
        self,
        controller: TrayAppController,
        *,
        once: bool = False,
        json_output: bool = False,
    ) -> None:
        self._controller = controller
        self._once = once
        self._json_output = json_output

    def _emit(self, snap: TraySnapshot) -> None:
        if self._json_output:
            print(json.dumps(snap.to_dict(), sort_keys=True), flush=True)
        else:
            bundle = (
                f"bundle=v{snap.bundle_version}"
                if snap.bundle_version is not None
                else "bundle=n/a"
            )
            print(
                f"[{snap.short_badge()}] state={snap.daemon_state} | "
                f"sync={snap.last_verified_sync} | "
                f"upstream={snap.upstream_freshness} | "
                f"alerts={snap.unread_alerts} | {bundle}",
                flush=True,
            )

    def run(self, stop_event: threading.Event) -> int:
        snap = self._controller.refresh()
        self._emit(snap)
        if self._once:
            return 0
        while not stop_event.wait(self._controller.poll_interval):
            snap = self._controller.refresh()
            self._emit(snap)
        return 0


class RumpsTrayBackend:
    """macOS menu bar backend backed by ``rumps`` (optional dependency)."""

    name = "rumps"

    def __init__(self, controller: TrayAppController) -> None:
        import rumps  # type: ignore[import-not-found]

        self._rumps = rumps
        self._controller = controller

    def run(self, stop_event: threading.Event) -> int:
        rumps = self._rumps
        controller = self._controller

        app = rumps.App("PanoPockets", title="PP", quit_button="Quit Tray")
        status_item = rumps.MenuItem("Status: Starting…")
        sync_item = rumps.MenuItem("Last Verified Sync: Checking…")
        fresh_item = rumps.MenuItem("Upstream Freshness: Checking…")
        alerts_item = rumps.MenuItem("Unread Alerts: 0")

        def update_ui(snap: TraySnapshot) -> None:
            app.title = snap.short_badge()
            status_item.title = f"Status: {snap.summary}"
            sync_item.title = f"Last Verified Sync: {snap.last_verified_sync}"
            fresh_item.title = f"Upstream Freshness: {snap.upstream_freshness}"
            alerts_item.title = f"Unread Alerts: {snap.unread_alerts}"

        def notify_result(title: str, ok: bool, message: str) -> None:
            rumps.notification(
                title="PanoPockets",
                subtitle=title if ok else f"{title} Error",
                message=message,
            )

        def on_open(_: Any) -> None:
            ok, msg = controller.open_ui()
            if not ok:
                notify_result("Open UI", ok, msg)

        def on_refresh(_: Any) -> None:
            update_ui(controller.refresh())

        def on_lock(_: Any) -> None:
            ok, msg = controller.lock()
            update_ui(controller.current_snapshot())
            notify_result("Lock Vault", ok, msg)

        def on_sign_out(_: Any) -> None:
            ok, msg = controller.sign_out()
            update_ui(controller.current_snapshot())
            notify_result("Sign Out", ok, msg)

        def on_tick(_: Any) -> None:
            if stop_event.is_set():
                rumps.quit_application()
                return
            update_ui(controller.refresh())

        app.menu = [
            status_item,
            sync_item,
            fresh_item,
            alerts_item,
            None,
            rumps.MenuItem("Open PanoPockets", callback=on_open),
            rumps.MenuItem("Refresh Status", callback=on_refresh),
            None,
            rumps.MenuItem("Lock Vault", callback=on_lock),
            rumps.MenuItem("Sign Out", callback=on_sign_out),
            None,
        ]

        update_ui(controller.refresh())
        timer = rumps.Timer(on_tick, controller.poll_interval)
        timer.start()
        try:
            app.run()
        finally:
            timer.stop()
        return 0


class PystrayBackend:
    """Windows/Linux system tray backend backed by ``pystray`` + ``Pillow``."""

    name = "pystray"

    def __init__(self, controller: TrayAppController) -> None:
        import pystray  # type: ignore[import-not-found]
        from PIL import Image, ImageDraw  # type: ignore[import-not-found]

        self._pystray = pystray
        self._Image = Image
        self._ImageDraw = ImageDraw
        self._controller = controller

    def _render_icon(self, state: str, unread_alerts: int) -> Any:
        color_map = {
            "online": "#1473E6",  # Spectrum blue
            "read_only_offline": "#CB6F10",  # Spectrum amber
            "locked": "#6E6E6E",
            "signed_out": "#6E6E6E",
            "unauthorized": "#D7373F",  # Spectrum red
            "unreachable": "#D7373F",
        }
        fill = color_map.get(state, "#1473E6")
        img = self._Image.new("RGBA", (64, 64), (0, 0, 0, 0))
        draw = self._ImageDraw.Draw(img)
        draw.rounded_rectangle((6, 6, 58, 58), radius=14, fill=fill)
        draw.ellipse((20, 20, 44, 44), fill="#FFFFFF")
        if unread_alerts > 0:
            draw.ellipse((42, 6, 60, 24), fill="#D7373F")
        return img

    def run(self, stop_event: threading.Event) -> int:
        pystray = self._pystray
        controller = self._controller

        def make_menu(get_snap: Callable[[], TraySnapshot]) -> Any:
            return pystray.Menu(
                pystray.MenuItem(lambda _: f"Status: {get_snap().summary}", None, enabled=False),
                pystray.MenuItem(
                    lambda _: f"Last Verified Sync: {get_snap().last_verified_sync}",
                    None,
                    enabled=False,
                ),
                pystray.MenuItem(
                    lambda _: f"Upstream Freshness: {get_snap().upstream_freshness}",
                    None,
                    enabled=False,
                ),
                pystray.MenuItem(
                    lambda _: f"Unread Alerts: {get_snap().unread_alerts}",
                    None,
                    enabled=False,
                ),
                pystray.Menu.SEPARATOR,
                pystray.MenuItem("Open PanoPockets", lambda icon, _: controller.open_ui(), default=True),
                pystray.MenuItem("Refresh Status", lambda icon, _: _sync_icon(icon)),
                pystray.Menu.SEPARATOR,
                pystray.MenuItem("Lock Vault", lambda icon, _: (controller.lock(), _sync_icon(icon))),
                pystray.MenuItem("Sign Out", lambda icon, _: (controller.sign_out(), _sync_icon(icon))),
                pystray.Menu.SEPARATOR,
                pystray.MenuItem("Quit Tray", lambda icon, _: (stop_event.set(), icon.stop())),
            )

        def _sync_icon(icon: Any) -> None:
            snap = controller.refresh()
            icon.icon = self._render_icon(snap.daemon_state, snap.unread_alerts)
            icon.title = (
                f"PanoPockets — {snap.summary} "
                f"(Sync: {snap.last_verified_sync}, Alerts: {snap.unread_alerts})"
            )
            icon.update_menu()

        initial = controller.refresh()
        icon = pystray.Icon(
            "panopockets",
            self._render_icon(initial.daemon_state, initial.unread_alerts),
            f"PanoPockets — {initial.summary}",
            menu=make_menu(controller.current_snapshot),
        )

        def poller() -> None:
            while not stop_event.wait(controller.poll_interval):
                try:
                    _sync_icon(icon)
                except Exception:
                    # Keep tray alive during daemon restart transitions.
                    continue
            icon.stop()

        poll_thread = threading.Thread(target=poller, daemon=True, name="tray-poller")
        poll_thread.start()
        try:
            icon.run()
        finally:
            stop_event.set()
            poll_thread.join(timeout=2.0)
        return 0


def _is_headless_environment(explicit_headless: bool) -> bool:
    if explicit_headless:
        return True
    if os.environ.get("PANOPOCKETS_TRAY_HEADLESS", "").strip() in {"1", "true", "yes"}:
        return True
    if os.environ.get("CI", "").strip().lower() in {"1", "true"}:
        return True
    if sys.platform.startswith("linux") and not (
        os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")
    ):
        return True
    return False


def select_backend(
    controller: TrayAppController,
    *,
    headless: bool = False,
    once: bool = False,
    json_output: bool = False,
) -> TrayBackend:
    """Choose the best available tray backend, degrading cleanly to headless."""
    if once or _is_headless_environment(headless):
        return HeadlessTrayBackend(controller, once=once, json_output=json_output)

    if sys.platform == "darwin":
        try:
            return RumpsTrayBackend(controller)
        except ImportError:
            pass

    try:
        return PystrayBackend(controller)
    except ImportError:
        return HeadlessTrayBackend(controller, once=once, json_output=json_output)


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="panopockets-tray",
        description="PanoPockets Menu Bar / System Tray companion (authenticated daemon IPC).",
    )
    parser.add_argument(
        "--headless",
        action="store_true",
        help="Run without GUI tray libraries (suitable for CI / SSH / containers).",
    )
    parser.add_argument(
        "--once",
        action="store_true",
        help="Fetch and print a single status snapshot and exit (implies headless).",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit JSON output in headless mode.",
    )
    parser.add_argument(
        "--interval",
        type=float,
        default=DEFAULT_POLL_INTERVAL_SECONDS,
        help="Polling interval in seconds (default: 15, minimum: 2).",
    )
    parser.add_argument(
        "--token-stdin",
        action="store_true",
        help="Read the IPC bearer token from stdin (never passed via CLI args).",
    )
    parser.add_argument(
        "--action",
        choices=("run", "status", "open-ui", "lock", "sign-out"),
        default="run",
        help="Run the tray loop or execute a single authenticated tray action.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    try:
        token = _load_ipc_token(from_stdin=args.token_stdin)
        client = DaemonIPCClient.from_environment(token=token)
        ui_url = os.environ.get("PANOPOCKETS_UI_URL", DEFAULT_UI_URL).strip()
        validate_loopback_url(ui_url, label="PANOPOCKETS_UI_URL")
    except IPCError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    controller = TrayAppController(client=client, ui_url=ui_url, poll_interval=args.interval)

    if args.action == "status":
        return HeadlessTrayBackend(controller, once=True, json_output=args.json).run(
            threading.Event()
        )
    if args.action == "open-ui":
        ok, msg = controller.open_ui()
        print(msg, file=sys.stdout if ok else sys.stderr)
        return 0 if ok else 1
    if args.action == "lock":
        ok, msg = controller.lock()
        print(msg, file=sys.stdout if ok else sys.stderr)
        return 0 if ok else 1
    if args.action == "sign-out":
        ok, msg = controller.sign_out()
        print(msg, file=sys.stdout if ok else sys.stderr)
        return 0 if ok else 1

    stop_event = threading.Event()

    def _handle_signal(_signum: int, _frame: Any) -> None:
        stop_event.set()

    signal.signal(signal.SIGINT, _handle_signal)
    signal.signal(signal.SIGTERM, _handle_signal)

    backend = select_backend(
        controller,
        headless=args.headless,
        once=args.once,
        json_output=args.json,
    )
    if backend.name == "headless" and not args.json and not args.once:
        print(
            f"PanoPockets tray running in headless mode (transport={client.transport_label})",
            file=sys.stderr,
        )
    return backend.run(stop_event)


if __name__ == "__main__":
    raise SystemExit(main())
