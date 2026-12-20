"""Phase 2 encrypted user-own data plane and ephemeral :memory: FTS5."""

from panopockets.daemon.storage.encrypted_db import (
    EncryptedAuditSink,
    EncryptedDatabase,
    EncryptedSqliteSaver,
    StorageClosedError,
)
from panopockets.daemon.storage.encrypted_vfs import (
    EncryptedMemoryBackend,
    VFSEntry,
    VFSGrepMatch,
    VFSNotFoundError,
    VFSPermissionError,
)
from panopockets.daemon.storage.ephemeral_fts import (
    EphemeralFTSIndex,
    FTSClosedError,
    FTSSearchHit,
)
from panopockets.daemon.storage.keystore import (
    DEFAULT_DEV_SERVICE_PREFIX,
    InMemoryKeyStore,
    KeyEvictedError,
    KeyStoreError,
    OSKeyringKeyStore,
    PrincipalKeyManager,
    SubkeyBundle,
    derive_subkey_bundle,
)
from panopockets.daemon.storage.user_vault import (
    ActiveUserVault,
    InsecureVaultPathError,
    StaleGenerationError,
    UserVaultManager,
    VaultError,
    VaultLockedError,
    validate_opaque_principal_id,
    validate_vault_root,
)

__all__ = [
    "DEFAULT_DEV_SERVICE_PREFIX",
    "ActiveUserVault",
    "EncryptedAuditSink",
    "EncryptedDatabase",
    "EncryptedMemoryBackend",
    "EncryptedSqliteSaver",
    "EphemeralFTSIndex",
    "FTSClosedError",
    "FTSSearchHit",
    "InMemoryKeyStore",
    "InsecureVaultPathError",
    "KeyEvictedError",
    "KeyStoreError",
    "OSKeyringKeyStore",
    "PrincipalKeyManager",
    "StaleGenerationError",
    "StorageClosedError",
    "SubkeyBundle",
    "UserVaultManager",
    "VFSEntry",
    "VFSGrepMatch",
    "VFSNotFoundError",
    "VFSPermissionError",
    "VaultError",
    "VaultLockedError",
    "derive_subkey_bundle",
    "validate_opaque_principal_id",
    "validate_vault_root",
]
