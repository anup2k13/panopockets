"""Port 4: KeyStoreProvider (OS Keychain / DPAPI 32-byte master key)."""

from __future__ import annotations

from typing import Protocol, runtime_checkable


@runtime_checkable
class KeyStoreProvider(Protocol):
    """Stores a single 32-byte master key and install salt in OS secure storage."""

    def get_or_create_master_key(self, namespace: str) -> bytes:
        """Return the 32-byte master key for namespace, creating one if absent."""
        ...

    def get_master_key(self, namespace: str) -> bytes | None:
        """Return the 32-byte master key for namespace, or None if not found."""
        ...

    def delete_master_key(self, namespace: str) -> None:
        """Remove the stored master key for namespace."""
        ...

    def get_or_create_install_salt(self, namespace: str) -> bytes:
        """Return the persistent random install salt used for opaque principal IDs."""
        ...
