"""Per-user isolated vault lifecycle, OS backup exclusions, and session_generation fencing."""

from __future__ import annotations

import asyncio
import contextlib
import logging
import os
import re
import shutil
import stat
import subprocess
import sys
import threading
import weakref
from dataclasses import dataclass
from pathlib import Path

from panopockets.common.crypto import compute_opaque_principal_id
from panopockets.common.models import Principal
from panopockets.daemon.storage.encrypted_db import (
    EncryptedAuditSink,
    EncryptedDatabase,
    EncryptedSqliteSaver,
)
from panopockets.daemon.storage.encrypted_vfs import EncryptedMemoryBackend
from panopockets.daemon.storage.ephemeral_fts import EphemeralFTSIndex
from panopockets.daemon.storage.keystore import PrincipalKeyManager, SubkeyBundle
from panopockets.ports.keystore import KeyStoreProvider

logger = logging.getLogger(__name__)

_OPAQUE_ID_RE = re.compile(r"^[0-9a-f]{24}$")
_CLOUD_SYNC_MARKERS: tuple[str, ...] = (
    "library/mobile documents",
    "com~apple~clouddocs",
    "icloud drive",
    "onedrive",
    "dropbox",
    "google drive",
)
_DIR_MODE_0700 = stat.S_IRUSR | stat.S_IWUSR | stat.S_IXUSR


class VaultError(RuntimeError):
    """Base error for user vault lifecycle operations."""


class VaultLockedError(VaultError):
    """Raised when accessing vault resources while signed out / locked."""


class StaleGenerationError(VaultError):
    """Raised when an in-flight write carries an obsolete or mismatched session_generation."""


class InsecureVaultPathError(VaultError):
    """Raised when vault root is inside a cloud-synced folder or uses a non-opaque ID."""


def validate_vault_root(base_dir: Path) -> Path:
    """Resolve base_dir and reject cloud-synced locations (iCloud, OneDrive, Dropbox, Drive)."""
    resolved = base_dir.expanduser().resolve()
    lowered = resolved.as_posix().lower()
    for marker in _CLOUD_SYNC_MARKERS:
        if marker in lowered:
            raise InsecureVaultPathError(
                f"Vault path {resolved} is inside a cloud-synced directory ({marker!r})"
            )
    return resolved


def validate_opaque_principal_id(opaque_id: str) -> str:
    """Ensure vault directory names are strictly opaque 24-hex HMAC keys (never emails)."""
    if not _OPAQUE_ID_RE.match(opaque_id):
        raise InsecureVaultPathError(
            f"Vault principal ID must be a 24-char lowercase hex HMAC digest; got {opaque_id!r}"
        )
    return opaque_id


def _ensure_private_dir(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True)
    os.chmod(path, _DIR_MODE_0700)


def _apply_os_exclusions(vault_dir: Path, *, enable_tmutil: bool) -> None:
    # Spotlight exclusion marker (macOS).
    marker = vault_dir / ".metadata_never_index"
    if not marker.exists():
        marker.write_bytes(b"")
        with contextlib.suppress(OSError):
            os.chmod(marker, stat.S_IRUSR | stat.S_IWUSR)
    # Best-effort Time Machine exclusion on macOS.
    if enable_tmutil and sys.platform == "darwin":
        try:
            subprocess.run(
                ["tmutil", "addexclusion", str(vault_dir)],
                check=False,
                capture_output=True,
                timeout=5,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            logger.debug("tmutil addexclusion skipped for %s: %s", vault_dir, exc)


@dataclass
class ActiveUserVault:
    """Handles for the currently unlocked user's isolated encrypted vault."""

    principal: Principal
    opaque_principal_id: str
    session_generation: int
    vault_dir: Path
    db_path: Path
    subkeys: SubkeyBundle
    db: EncryptedDatabase
    fts: EphemeralFTSIndex
    vfs: EncryptedMemoryBackend
    audit: EncryptedAuditSink
    checkpointer: EncryptedSqliteSaver
    _manager: UserVaultManager

    def assert_generation(self, generation: int) -> None:
        self._manager.assert_generation(self.opaque_principal_id, generation)


class UserVaultManager:
    """Manages `~/.panopockets/users/<opaque_principal_id>/` vaults and generation fencing."""

    def __init__(
        self,
        base_dir: Path,
        keystore: KeyStoreProvider,
        *,
        namespace: str = "panopockets-vault",
        enable_tmutil: bool = True,
        enforce_opaque_id_match: bool = True,
    ) -> None:
        self._base_dir = validate_vault_root(base_dir)
        self._users_dir = self._base_dir / "users"
        self._key_manager = PrincipalKeyManager(keystore, namespace=namespace)
        self._enable_tmutil = enable_tmutil
        self._enforce_opaque_id_match = enforce_opaque_id_match

        self._gen_lock = threading.Lock()
        self._generation = 0
        self._active: ActiveUserVault | None = None
        self._loop_locks: weakref.WeakKeyDictionary[
            asyncio.AbstractEventLoop, asyncio.Lock
        ] = weakref.WeakKeyDictionary()

    def _get_lifecycle_lock(self) -> asyncio.Lock:
        loop = asyncio.get_running_loop()
        with self._gen_lock:
            lock = self._loop_locks.get(loop)
            if lock is None:
                lock = asyncio.Lock()
                self._loop_locks[loop] = lock
            return lock

    @property
    def base_dir(self) -> Path:
        return self._base_dir

    @property
    def current_generation(self) -> int:
        with self._gen_lock:
            return self._generation

    @property
    def is_unlocked(self) -> bool:
        with self._gen_lock:
            return self._active is not None

    def derive_opaque_principal_id(self, principal: Principal) -> str:
        """Compute salted opaque partition ID from authoritative (issuer, tenant_id, subject_oid)."""
        salt = self._key_manager.get_install_salt()
        return compute_opaque_principal_id(
            salt,
            principal.issuer,
            principal.tenant_id,
            principal.subject_oid,
        )

    def assert_generation(self, opaque_principal_id: str, session_generation: int) -> None:
        """Reject writes from locked sessions, different users, or stale generations."""
        with self._gen_lock:
            active = self._active
            current = self._generation
        if active is None:
            raise StaleGenerationError(
                f"Vault is locked; rejecting generation {session_generation}"
            )
        if active.opaque_principal_id != opaque_principal_id:
            raise StaleGenerationError(
                f"Principal mismatch: active {active.opaque_principal_id!r}, "
                f"got {opaque_principal_id!r}"
            )
        if session_generation != current:
            raise StaleGenerationError(
                f"Stale session_generation {session_generation} != active {current}"
            )

    def get_active_vault(self) -> ActiveUserVault:
        with self._gen_lock:
            active = self._active
        if active is None:
            raise VaultLockedError("No user vault is currently unlocked")
        return active

    def vault_dir_for(self, opaque_principal_id: str) -> Path:
        validated = validate_opaque_principal_id(opaque_principal_id)
        return self._users_dir / validated

    async def unlock(
        self,
        principal: Principal,
        *,
        hydrate_fts: bool = True,
        read_pool_size: int = 4,
    ) -> ActiveUserVault:
        """Unlock (or switch to) the user's isolated vault and bump session_generation."""
        async with self._get_lifecycle_lock():
            return await self._unlock_serialized(
                principal,
                hydrate_fts=hydrate_fts,
                read_pool_size=read_pool_size,
            )

    async def _unlock_serialized(
        self,
        principal: Principal,
        *,
        hydrate_fts: bool = True,
        read_pool_size: int = 4,
    ) -> ActiveUserVault:
        if self._active is not None:
            await self._lock_serialized()

        derived_id = validate_opaque_principal_id(self.derive_opaque_principal_id(principal))
        if self._enforce_opaque_id_match and principal.opaque_id and principal.opaque_id != derived_id:
            raise VaultError(
                f"Principal opaque_id {principal.opaque_id!r} does not match "
                f"install-salted derivation {derived_id!r}"
            )
        bound_principal = principal.model_copy(update={"opaque_id": derived_id})

        _ensure_private_dir(self._base_dir)
        _ensure_private_dir(self._users_dir)
        vault_dir = self.vault_dir_for(derived_id)
        _ensure_private_dir(vault_dir)
        _apply_os_exclusions(vault_dir, enable_tmutil=self._enable_tmutil)

        subkeys = self._key_manager.unlock(derived_id)
        db_path = vault_dir / "vault.sqlite"

        with self._gen_lock:
            self._generation += 1
            session_gen = self._generation

        def _gen_check(gen: int) -> None:
            self.assert_generation(derived_id, gen)

        db = EncryptedDatabase(
            db_path=db_path,
            principal_id=derived_id,
            subkeys=subkeys,
            read_pool_size=read_pool_size,
            generation_checker=_gen_check,
        )
        try:
            await db.start()
        except BaseException:
            await db.close()
            self._key_manager.evict_principal(derived_id)
            raise

        fts = EphemeralFTSIndex()
        vfs = EncryptedMemoryBackend()
        audit = EncryptedAuditSink(db, session_generation_provider=lambda: session_gen)
        checkpointer = EncryptedSqliteSaver(db, session_generation_provider=lambda: session_gen)

        active = ActiveUserVault(
            principal=bound_principal,
            opaque_principal_id=derived_id,
            session_generation=session_gen,
            vault_dir=vault_dir,
            db_path=db_path,
            subkeys=subkeys,
            db=db,
            fts=fts,
            vfs=vfs,
            audit=audit,
            checkpointer=checkpointer,
            _manager=self,
        )
        with self._gen_lock:
            self._active = active

        if hydrate_fts:
            try:
                records = await db.list_records()
                fts.hydrate_records(records)
                vfs.load_records(records)
                memories = await db.list_memories()
                vfs.load_memories(memories)
            except BaseException:
                await self._lock_serialized()
                raise

        return active

    async def lock(self, *, wipe_on_disk: bool = False) -> None:
        """Invalidate session_generation, wipe RAM FTS5/VFS/subkeys, and close DB handles."""
        async with self._get_lifecycle_lock():
            await self._lock_serialized(wipe_on_disk=wipe_on_disk)

    async def _lock_serialized(self, *, wipe_on_disk: bool = False) -> None:
        with self._gen_lock:
            active = self._active
            self._active = None
            # Advance generation so any concurrent task with the old generation is rejected.
            self._generation += 1

        if active is None:
            self._key_manager.evict_all()
            return

        try:
            active.fts.close_and_wipe()
        finally:
            try:
                active.vfs.wipe()
            finally:
                try:
                    await active.db.close()
                finally:
                    self._key_manager.evict_principal(active.opaque_principal_id)

        if wipe_on_disk and active.vault_dir.exists():
            shutil.rmtree(active.vault_dir, ignore_errors=False)

    async def switch_user(
        self,
        new_principal: Principal,
        *,
        hydrate_fts: bool = True,
        read_pool_size: int = 4,
    ) -> ActiveUserVault:
        """Lock/wipe the active session and unlock new_principal with a fresh generation."""
        async with self._get_lifecycle_lock():
            await self._lock_serialized()
            return await self._unlock_serialized(
                new_principal,
                hydrate_fts=hydrate_fts,
                read_pool_size=read_pool_size,
            )
