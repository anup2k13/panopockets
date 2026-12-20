"""Daemon lifecycle: single-instance lockfile, UDS 0600 cleanup, sleep/wake coalescing."""

from __future__ import annotations

import asyncio
import contextlib
import inspect
import logging
import os
import stat
import sys
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)

DEFAULT_RUN_DIR = Path.home() / ".panopockets" / "run"
DEFAULT_LOCK_PATH = DEFAULT_RUN_DIR / "daemon.lock"
DEFAULT_SOCKET_PATH = DEFAULT_RUN_DIR / "daemon.sock"


class DuplicateDaemonError(RuntimeError):
    """Raised when another daemon instance already holds the single-instance lockfile."""


class SingleInstanceLock:
    """Non-blocking exclusive process lockfile preventing duplicate daemon schedulers."""

    def __init__(self, lock_path: Path = DEFAULT_LOCK_PATH) -> None:
        self._lock_path = lock_path.expanduser()
        self._fd: int | None = None

    @property
    def lock_path(self) -> Path:
        return self._lock_path

    @property
    def is_acquired(self) -> bool:
        return self._fd is not None

    def acquire(self) -> None:
        if self._fd is not None:
            return
        self._lock_path.parent.mkdir(parents=True, exist_ok=True)
        with contextlib.suppress(OSError):
            os.chmod(self._lock_path.parent, stat.S_IRUSR | stat.S_IWUSR | stat.S_IXUSR)

        flags = os.O_CREAT | os.O_RDWR
        fd = os.open(str(self._lock_path), flags, stat.S_IRUSR | stat.S_IWUSR)
        try:
            if sys.platform != "win32":
                import fcntl

                try:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                except BlockingIOError as exc:
                    raise DuplicateDaemonError(
                        f"Another PanoPockets daemon holds lock {self._lock_path}"
                    ) from exc
            else:  # pragma: no cover - Windows path
                import msvcrt

                try:
                    msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
                except OSError as exc:
                    raise DuplicateDaemonError(
                        f"Another PanoPockets daemon holds lock {self._lock_path}"
                    ) from exc

            os.ftruncate(fd, 0)
            os.write(fd, f"{os.getpid()}\n{int(time.time())}\n".encode())
            self._fd = fd
        except BaseException:
            os.close(fd)
            raise

    def release(self) -> None:
        if self._fd is None:
            return
        fd = self._fd
        self._fd = None
        try:
            if sys.platform != "win32":
                import fcntl

                with contextlib.suppress(OSError):
                    fcntl.flock(fd, fcntl.LOCK_UN)
            else:  # pragma: no cover - Windows path
                import msvcrt

                with contextlib.suppress(OSError):
                    msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
        finally:
            with contextlib.suppress(OSError):
                os.close(fd)

    def __enter__(self) -> SingleInstanceLock:
        self.acquire()
        return self

    def __exit__(self, *_: object) -> None:
        self.release()


def prepare_uds_socket_path(socket_path: Path = DEFAULT_SOCKET_PATH) -> Path:
    """Create 0700 parent dir and remove any stale socket file (never unlinking regular files)."""
    resolved = socket_path.expanduser()
    resolved.parent.mkdir(parents=True, exist_ok=True)
    with contextlib.suppress(OSError):
        os.chmod(resolved.parent, stat.S_IRUSR | stat.S_IWUSR | stat.S_IXUSR)

    if resolved.exists() or resolved.is_symlink():
        st = resolved.lstat()
        if not stat.S_ISSOCK(st.st_mode):
            raise RuntimeError(f"Refusing to overwrite non-socket path: {resolved}")
        resolved.unlink()
    return resolved


def enforce_uds_socket_permissions(socket_path: Path) -> None:
    """Restrict UDS socket permissions strictly to owner (0600)."""
    if socket_path.exists():
        os.chmod(socket_path, stat.S_IRUSR | stat.S_IWUSR)


def cleanup_uds_socket(socket_path: Path) -> None:
    """Safely remove UDS socket on graceful shutdown."""
    if socket_path.exists() or socket_path.is_symlink():
        with contextlib.suppress(OSError):
            st = socket_path.lstat()
            if stat.S_ISSOCK(st.st_mode):
                socket_path.unlink()


class SleepWakeObserver:
    """Detects laptop sleep/wake clock jumps and coalesces wake recovery callbacks."""

    def __init__(
        self,
        *,
        sleep_threshold_seconds: float = 30.0,
        coalesce_window_seconds: float = 2.0,
        initial_wall: float | None = None,
        initial_mono: float | None = None,
    ) -> None:
        self._sleep_threshold = sleep_threshold_seconds
        self._coalesce_window = coalesce_window_seconds
        self._last_wall = time.time() if initial_wall is None else initial_wall
        self._last_mono = time.monotonic() if initial_mono is None else initial_mono
        self._last_wake_dispatch = 0.0
        self._callbacks: list[Callable[[], Any]] = []
        self._wake_count = 0

    @property
    def wake_count(self) -> int:
        return self._wake_count

    def register_callback(self, callback: Callable[[], Any]) -> None:
        self._callbacks.append(callback)

    def check_clock_jump(
        self,
        *,
        wall_now: float | None = None,
        mono_now: float | None = None,
    ) -> bool:
        """Return True if wall clock jumped significantly ahead of monotonic clock (wake)."""
        cur_wall = time.time() if wall_now is None else wall_now
        cur_mono = time.monotonic() if mono_now is None else mono_now
        wall_delta = cur_wall - self._last_wall
        mono_delta = cur_mono - self._last_mono
        self._last_wall = cur_wall
        self._last_mono = cur_mono
        return (wall_delta - mono_delta) > self._sleep_threshold

    async def notify_wake(self, *, force: bool = False) -> bool:
        """Run wake callbacks at most once per coalesce_window_seconds."""
        now_mono = time.monotonic()
        if (
            not force
            and self._last_wake_dispatch > 0
            and (now_mono - self._last_wake_dispatch) < self._coalesce_window
        ):
            return False
        self._last_wake_dispatch = now_mono
        self._wake_count += 1
        for cb in list(self._callbacks):
            try:
                res = cb()
                if inspect.isawaitable(res):
                    await res
            except Exception as exc:
                logger.warning("SleepWakeObserver callback failed: %s", exc)
        return True


class DaemonLifecycle:
    """Coordinates single-instance lock, UDS socket cleanup, wake hooks, and LIFO shutdown."""

    def __init__(
        self,
        *,
        lock_path: Path = DEFAULT_LOCK_PATH,
        socket_path: Path | None = None,
    ) -> None:
        self.instance_lock = SingleInstanceLock(lock_path)
        self.socket_path = socket_path
        self.sleep_wake = SleepWakeObserver()
        self._shutdown_hooks: list[Callable[[], Any]] = []
        self._tasks: set[asyncio.Task[Any]] = set()
        self._shutting_down = False
        self._socket_prepared = False

    def register_shutdown_hook(self, hook: Callable[[], Any]) -> None:
        self._shutdown_hooks.append(hook)

    def track_task(self, task: asyncio.Task[Any]) -> asyncio.Task[Any]:
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)
        return task

    def startup(self, *, acquire_lock: bool = True) -> None:
        self._shutting_down = False
        if acquire_lock:
            self.instance_lock.acquire()
        if self.socket_path is not None and not self._socket_prepared:
            prepare_uds_socket_path(self.socket_path)
            self._socket_prepared = True

    async def shutdown(self) -> None:
        if self._shutting_down:
            return
        self._shutting_down = True

        for task in list(self._tasks):
            task.cancel()
        if self._tasks:
            await asyncio.gather(*list(self._tasks), return_exceptions=True)

        for hook in reversed(self._shutdown_hooks):
            try:
                res = hook()
                if inspect.isawaitable(res):
                    await res
            except Exception as exc:
                logger.warning("Shutdown hook failed: %s", exc)

        if self.socket_path is not None:
            cleanup_uds_socket(self.socket_path)
            self._socket_prepared = False
        self.instance_lock.release()
