"""OS Keychain / DPAPI master key store and zeroable HKDF-SHA256 subkey bundles."""

from __future__ import annotations

import base64
import contextlib
import os
import threading
from typing import Any

from panopockets.common.crypto import (
    HKDF_DOMAINS,
    MASTER_KEY_BYTES,
    derive_subkey,
    generate_master_key,
)
from panopockets.ports.keystore import KeyStoreProvider

DEFAULT_DEV_SERVICE_PREFIX = "panopockets-dev"
INSTALL_SALT_BYTES = 32
_MASTER_KEY_ACCOUNT = "master_key_v1"
_INSTALL_SALT_ACCOUNT = "install_salt_v1"


class KeyStoreError(RuntimeError):
    """Raised when OS credential storage fails or holds malformed key material."""


class KeyEvictedError(KeyStoreError):
    """Raised when accessing a SubkeyBundle after lock/sign-out zeroing."""


def _zero_bytearray(buf: bytearray) -> None:
    """Overwrite mutable key buffer with zeroes in place."""
    for idx in range(len(buf)):
        buf[idx] = 0


def _decode_key_b64(encoded: str, expected_len: int, *, label: str) -> bytes:
    try:
        raw = base64.b64decode(encoded.encode("ascii"), validate=True)
    except Exception as exc:
        raise KeyStoreError(f"Malformed base64 for {label}: {exc}") from exc
    if len(raw) != expected_len:
        raise KeyStoreError(
            f"Unexpected length for {label}: expected {expected_len} bytes, got {len(raw)}"
        )
    return raw


class InMemoryKeyStore:
    """Headless/CI implementation of KeyStoreProvider (never persists keys to disk)."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._master_keys: dict[str, bytearray] = {}
        self._install_salts: dict[str, bytearray] = {}

    def get_or_create_master_key(self, namespace: str) -> bytes:
        if not namespace:
            raise ValueError("namespace must be non-empty")
        with self._lock:
            existing = self._master_keys.get(namespace)
            if existing is not None:
                return bytes(existing)
            created = bytearray(generate_master_key())
            self._master_keys[namespace] = created
            return bytes(created)

    def get_master_key(self, namespace: str) -> bytes | None:
        with self._lock:
            existing = self._master_keys.get(namespace)
            return bytes(existing) if existing is not None else None

    def delete_master_key(self, namespace: str) -> None:
        with self._lock:
            existing = self._master_keys.pop(namespace, None)
            if existing is not None:
                _zero_bytearray(existing)

    def get_or_create_install_salt(self, namespace: str) -> bytes:
        if not namespace:
            raise ValueError("namespace must be non-empty")
        with self._lock:
            existing = self._install_salts.get(namespace)
            if existing is not None:
                return bytes(existing)
            salt = bytearray(os.urandom(INSTALL_SALT_BYTES))
            self._install_salts[namespace] = salt
            return bytes(salt)

    def clear(self) -> None:
        """Zero and remove all stored master keys and install salts."""
        with self._lock:
            for buf in self._master_keys.values():
                _zero_bytearray(buf)
            for buf in self._install_salts.values():
                _zero_bytearray(buf)
            self._master_keys.clear()
            self._install_salts.clear()


class OSKeyringKeyStore:
    """macOS Keychain / Windows DPAPI Credential Manager implementation of KeyStoreProvider.

    Stores ONLY a single 32-byte random master key (44 base64 chars) and a 32-byte
    install salt per namespace — well under Windows Credential Manager's 2,560-byte cap.
    """

    def __init__(
        self,
        *,
        service_prefix: str = DEFAULT_DEV_SERVICE_PREFIX,
        keyring_backend: Any | None = None,
    ) -> None:
        if not service_prefix:
            raise ValueError("service_prefix must be non-empty")
        self._service_prefix = service_prefix
        self._keyring = keyring_backend

    def _backend(self) -> Any:
        if self._keyring is not None:
            return self._keyring
        try:
            import keyring

            return keyring
        except ImportError as exc:
            raise KeyStoreError("keyring package is not installed") from exc

    def _service_name(self, namespace: str) -> str:
        if not namespace:
            raise ValueError("namespace must be non-empty")
        return f"{self._service_prefix}:{namespace}"

    def _read_secret(self, service: str, account: str, expected_len: int) -> bytes | None:
        try:
            value = self._backend().get_password(service, account)
        except Exception as exc:
            raise KeyStoreError(f"Keyring read failed for {service}/{account}: {exc}") from exc
        if value is None:
            return None
        return _decode_key_b64(value, expected_len, label=f"{service}/{account}")

    def _write_secret(self, service: str, account: str, raw: bytes) -> None:
        encoded = base64.b64encode(raw).decode("ascii")
        try:
            self._backend().set_password(service, account, encoded)
        except Exception as exc:
            raise KeyStoreError(f"Keyring write failed for {service}/{account}: {exc}") from exc

    def get_master_key(self, namespace: str) -> bytes | None:
        return self._read_secret(
            self._service_name(namespace),
            _MASTER_KEY_ACCOUNT,
            MASTER_KEY_BYTES,
        )

    def get_or_create_master_key(self, namespace: str) -> bytes:
        service = self._service_name(namespace)
        existing = self._read_secret(service, _MASTER_KEY_ACCOUNT, MASTER_KEY_BYTES)
        if existing is not None:
            return existing
        created = generate_master_key()
        self._write_secret(service, _MASTER_KEY_ACCOUNT, created)
        return created

    def delete_master_key(self, namespace: str) -> None:
        service = self._service_name(namespace)
        try:
            backend = self._backend()
            if backend.get_password(service, _MASTER_KEY_ACCOUNT) is not None:
                backend.delete_password(service, _MASTER_KEY_ACCOUNT)
        except Exception as exc:
            raise KeyStoreError(f"Keyring delete failed for {service}: {exc}") from exc

    def get_or_create_install_salt(self, namespace: str) -> bytes:
        service = self._service_name(namespace)
        existing = self._read_secret(service, _INSTALL_SALT_ACCOUNT, INSTALL_SALT_BYTES)
        if existing is not None:
            return existing
        created = os.urandom(INSTALL_SALT_BYTES)
        self._write_secret(service, _INSTALL_SALT_ACCOUNT, created)
        return created


class SubkeyBundle:
    """Domain-separated HKDF-SHA256 subkeys held in mutable, zeroable buffers."""

    def __init__(self, principal_id: str, subkeys: dict[str, bytearray]) -> None:
        missing = set(HKDF_DOMAINS) - set(subkeys.keys())
        if missing:
            raise ValueError(f"SubkeyBundle missing domains: {sorted(missing)}")
        self._principal_id = principal_id
        self._subkeys: dict[str, bytearray] = subkeys
        self._evicted = False
        self._lock = threading.Lock()

    @property
    def principal_id(self) -> str:
        return self._principal_id

    @property
    def is_evicted(self) -> bool:
        with self._lock:
            return self._evicted

    def get(self, domain: str) -> bytes:
        if domain not in HKDF_DOMAINS:
            raise ValueError(f"Unknown HKDF domain: {domain!r}")
        with self._lock:
            if self._evicted or domain not in self._subkeys:
                raise KeyEvictedError(
                    f"Subkey {domain!r} for principal {self._principal_id!r} has been evicted"
                )
            return bytes(self._subkeys[domain])

    @property
    def k_records(self) -> bytes:
        return self.get("k_records")

    @property
    def k_diffs(self) -> bytes:
        return self.get("k_diffs")

    @property
    def k_checkpoints(self) -> bytes:
        return self.get("k_checkpoints")

    @property
    def k_memory(self) -> bytes:
        return self.get("k_memory")

    @property
    def k_audit(self) -> bytes:
        return self.get("k_audit")

    def evict(self) -> None:
        """Zero all derived subkeys in memory and mark bundle unusable."""
        with self._lock:
            for buf in self._subkeys.values():
                _zero_bytearray(buf)
            self._subkeys.clear()
            self._evicted = True

    def __del__(self) -> None:  # pragma: no cover - best-effort finalizer
        with contextlib.suppress(Exception):
            self.evict()


def derive_subkey_bundle(master_key: bytes, *, principal_id: str) -> SubkeyBundle:
    """Derive all 5 HKDF-SHA256 subkeys for principal_id into zeroable buffers."""
    if len(master_key) != MASTER_KEY_BYTES:
        raise ValueError(f"master_key must be exactly {MASTER_KEY_BYTES} bytes")
    if not principal_id:
        raise ValueError("principal_id must be non-empty")
    master_buf = bytearray(master_key)
    try:
        derived = {
            domain: bytearray(derive_subkey(bytes(master_buf), domain, principal_id=principal_id))
            for domain in HKDF_DOMAINS
        }
        return SubkeyBundle(principal_id=principal_id, subkeys=derived)
    finally:
        _zero_bytearray(master_buf)


class PrincipalKeyManager:
    """Manages active per-principal HKDF subkey bundles backed by a KeyStoreProvider."""

    def __init__(self, keystore: KeyStoreProvider, *, namespace: str = "vault") -> None:
        self._keystore = keystore
        self._namespace = namespace
        self._lock = threading.Lock()
        self._active: dict[str, SubkeyBundle] = {}

    @property
    def keystore(self) -> KeyStoreProvider:
        return self._keystore

    def _principal_namespace(self, principal_id: str) -> str:
        return f"{self._namespace}:{principal_id}"

    def unlock(self, principal_id: str) -> SubkeyBundle:
        """Fetch/create the 32-byte master key and derive in-memory subkeys."""
        ns = self._principal_namespace(principal_id)
        master_buf = bytearray(self._keystore.get_or_create_master_key(ns))
        try:
            bundle = derive_subkey_bundle(bytes(master_buf), principal_id=principal_id)
        finally:
            _zero_bytearray(master_buf)
        with self._lock:
            old = self._active.get(principal_id)
            if old is not None:
                old.evict()
            self._active[principal_id] = bundle
        return bundle

    def get_install_salt(self) -> bytes:
        """Return the persistent install salt for opaque principal ID derivation."""
        return self._keystore.get_or_create_install_salt(self._namespace)

    def evict_principal(self, principal_id: str) -> None:
        """Zero and remove derived subkeys for principal_id from RAM."""
        with self._lock:
            bundle = self._active.pop(principal_id, None)
        if bundle is not None:
            bundle.evict()

    def evict_all(self) -> None:
        """Zero and remove all active derived subkeys from RAM."""
        with self._lock:
            bundles = list(self._active.values())
            self._active.clear()
        for bundle in bundles:
            bundle.evict()
