"""Cryptographic primitives and TUF-Lite verification for PanoPockets."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import secrets
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from pydantic import BaseModel, ValidationError

from panopockets.common.models import (
    BundleManifest,
    ControlPlaneBundlePayload,
    Environment,
    KeyEntry,
    RoleThreshold,
    RootMeta,
    Signature,
    SignedEnvelope,
    TimestampMeta,
    TufRole,
    VerifiedBundle,
)

HKDF_DOMAINS: tuple[str, ...] = (
    "k_records",
    "k_diffs",
    "k_checkpoints",
    "k_memory",
    "k_audit",
)

MASTER_KEY_BYTES = 32
AES_GCM_NONCE_BYTES = 12
DEFAULT_MAX_CLOCK_SKEW = timedelta(minutes=5)
_SEMVER_RE = re.compile(r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$")


# ---------------------------------------------------------------------------
# TUF-Lite Verification Exceptions
# ---------------------------------------------------------------------------


class BundleVerificationError(Exception):
    """Base error raised when TUF-Lite bundle verification fails."""


class BundleSignatureError(BundleVerificationError):
    """Raised when signatures are invalid or below role threshold."""


class BundleRevokedKeyError(BundleSignatureError):
    """Raised when a required signature relies on a revoked key."""


class BundleRollbackError(BundleVerificationError):
    """Raised when root, bundle, or timestamp version rolls back."""


class BundleExpiredError(BundleVerificationError):
    """Raised when root, manifest, or timestamp metadata has expired."""


class BundleScopeMismatchError(BundleVerificationError):
    """Raised when tenant_id or environment does not match expectations."""


class IncompatibleDaemonError(BundleVerificationError):
    """Raised when daemon version is below manifest.min_daemon_version."""


class BundleIntegrityError(BundleVerificationError):
    """Raised when manifest hash or bundle file set/hashes do not match."""


# ---------------------------------------------------------------------------
# Hashing, Canonical JSON, Principal Binding & Randomness
# ---------------------------------------------------------------------------


def _ensure_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


def _json_default(value: Any) -> Any:
    if isinstance(value, datetime):
        return _ensure_utc(value).isoformat().replace("+00:00", "Z")
    if isinstance(value, BaseModel):
        return value.model_dump(mode="json")
    if isinstance(value, (bytes, bytearray)):
        return base64.b64encode(bytes(value)).decode("ascii")
    if isinstance(value, (set, frozenset)):
        return sorted(value)
    raise TypeError(f"Object of type {type(value).__name__} is not JSON serializable")


def canonical_json_bytes(obj: Any) -> bytes:
    """Serialize data deterministically for hashing and Ed25519 signing."""
    if isinstance(obj, BaseModel):
        payload: Any = obj.model_dump(mode="json")
    else:
        payload = obj
    rendered = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
        default=_json_default,
    )
    return rendered.encode("utf-8")


def sha256_hex(data: bytes) -> str:
    """Return lowercase hexadecimal SHA-256 digest."""
    return hashlib.sha256(data).hexdigest()


def generate_csprng_hex(num_bytes: int = 32) -> str:
    """Generate a CSPRNG hexadecimal token (default 256-bit)."""
    if num_bytes < 16:
        raise ValueError("num_bytes must be at least 16")
    return secrets.token_hex(num_bytes)


def generate_master_key() -> bytes:
    """Generate a 32-byte random master key for OS Keychain / DPAPI storage."""
    return os.urandom(MASTER_KEY_BYTES)


def compute_opaque_principal_id(
    install_salt: bytes,
    issuer: str,
    tenant_id: str,
    subject_oid: str,
) -> str:
    """Compute opaque salted principal directory key (24 hex chars).

    Matches Section 3.3: HMAC-SHA256(install_salt, f"{issuer}|{tenant_id}|{subject_oid}")[:24].
    """
    if len(install_salt) < 16:
        raise ValueError("install_salt must be at least 16 bytes")
    if not issuer or not tenant_id or not subject_oid:
        raise ValueError("issuer, tenant_id, and subject_oid must be non-empty")
    message = f"{issuer}|{tenant_id}|{subject_oid}".encode()
    return hmac.new(install_salt, message, hashlib.sha256).hexdigest()[:24]


# ---------------------------------------------------------------------------
# HKDF-SHA256 & AES-256-GCM
# ---------------------------------------------------------------------------


def derive_subkey(
    master_key: bytes,
    domain: str,
    *,
    principal_id: str | None = None,
) -> bytes:
    """Derive a domain-separated 256-bit subkey via HKDF-SHA256."""
    if len(master_key) != MASTER_KEY_BYTES:
        raise ValueError(f"master_key must be exactly {MASTER_KEY_BYTES} bytes")
    if domain not in HKDF_DOMAINS:
        raise ValueError(f"Unknown HKDF domain {domain!r}; expected one of {HKDF_DOMAINS}")
    salt = principal_id.encode("utf-8") if principal_id else None
    info = f"panopockets-v1|{domain}".encode()
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=MASTER_KEY_BYTES,
        salt=salt,
        info=info,
    )
    return hkdf.derive(master_key)


def derive_all_subkeys(
    master_key: bytes,
    *,
    principal_id: str | None = None,
) -> dict[str, bytes]:
    """Derive all five storage encryption subkeys from the 32-byte master key."""
    return {
        domain: derive_subkey(master_key, domain, principal_id=principal_id)
        for domain in HKDF_DOMAINS
    }


def build_record_aad(
    principal_id: str,
    table: str,
    record_id: str,
    schema_version: int = 1,
) -> bytes:
    """Construct canonical AES-GCM AAD preventing cross-row / cross-user swaps."""
    if not principal_id or not table or not record_id:
        raise ValueError("principal_id, table, and record_id must be non-empty")
    return f"{principal_id}|{table}|{record_id}|{schema_version}".encode()


def encrypt_aes_gcm(
    key: bytes,
    plaintext: bytes,
    aad: bytes,
    *,
    nonce: bytes | None = None,
) -> tuple[bytes, bytes]:
    """Encrypt bytes with AES-256-GCM and return (ciphertext_with_tag, nonce)."""
    if len(key) != MASTER_KEY_BYTES:
        raise ValueError(f"key must be exactly {MASTER_KEY_BYTES} bytes")
    chosen_nonce = os.urandom(AES_GCM_NONCE_BYTES) if nonce is None else nonce
    if len(chosen_nonce) != AES_GCM_NONCE_BYTES:
        raise ValueError(f"nonce must be exactly {AES_GCM_NONCE_BYTES} bytes")
    aesgcm = AESGCM(key)
    ciphertext = aesgcm.encrypt(chosen_nonce, plaintext, aad)
    return ciphertext, chosen_nonce


def decrypt_aes_gcm(
    key: bytes,
    ciphertext: bytes,
    nonce: bytes,
    aad: bytes,
) -> bytes:
    """Decrypt AES-256-GCM ciphertext; raises InvalidTag on tamper or wrong AAD."""
    if len(key) != MASTER_KEY_BYTES:
        raise ValueError(f"key must be exactly {MASTER_KEY_BYTES} bytes")
    if len(nonce) != AES_GCM_NONCE_BYTES:
        raise ValueError(f"nonce must be exactly {AES_GCM_NONCE_BYTES} bytes")
    aesgcm = AESGCM(key)
    return aesgcm.decrypt(nonce, ciphertext, aad)


# ---------------------------------------------------------------------------
# Ed25519 Key Management & Signing
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Ed25519KeyPair:
    """Ed25519 signing keypair with base64-encoded raw public key."""

    key_id: str
    private_key: Ed25519PrivateKey
    public_key_b64: str

    def export_private_key_b64(self) -> str:
        raw = self.private_key.private_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PrivateFormat.Raw,
            encryption_algorithm=serialization.NoEncryption(),
        )
        return base64.b64encode(raw).decode("ascii")

    @classmethod
    def from_private_key_b64(cls, key_id: str, private_key_b64: str) -> Ed25519KeyPair:
        raw = base64.b64decode(private_key_b64.encode("ascii"), validate=True)
        private_key = Ed25519PrivateKey.from_private_bytes(raw)
        public_key_b64 = export_public_key_b64(private_key.public_key())
        return cls(key_id=key_id, private_key=private_key, public_key_b64=public_key_b64)


def export_public_key_b64(public_key: Ed25519PublicKey) -> str:
    raw = public_key.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return base64.b64encode(raw).decode("ascii")


def generate_ed25519_keypair(key_id: str | None = None) -> Ed25519KeyPair:
    """Generate a fresh Ed25519 keypair."""
    private_key = Ed25519PrivateKey.generate()
    raw_pub = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    pub_b64 = base64.b64encode(raw_pub).decode("ascii")
    resolved_id = key_id or sha256_hex(raw_pub)[:16]
    return Ed25519KeyPair(
        key_id=resolved_id,
        private_key=private_key,
        public_key_b64=pub_b64,
    )


def sign_bytes(private_key: Ed25519PrivateKey, data: bytes) -> str:
    """Sign raw bytes with Ed25519 and return base64 signature."""
    sig = private_key.sign(data)
    return base64.b64encode(sig).decode("ascii")


def verify_signature_bytes(public_key_b64: str, data: bytes, sig_b64: str) -> bool:
    """Verify a base64 Ed25519 signature over raw bytes."""
    try:
        raw_pub = base64.b64decode(public_key_b64.encode("ascii"), validate=True)
        raw_sig = base64.b64decode(sig_b64.encode("ascii"), validate=True)
        public_key = Ed25519PublicKey.from_public_bytes(raw_pub)
        public_key.verify(raw_sig, data)
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False


def sign_envelope(
    signed_dict: dict[str, Any],
    keypairs: Sequence[Ed25519KeyPair],
) -> SignedEnvelope:
    """Create a SignedEnvelope over the canonical JSON encoding of signed_dict."""
    if not keypairs:
        raise ValueError("At least one signing keypair is required")
    canonical = canonical_json_bytes(signed_dict)
    sigs = tuple(
        Signature(key_id=kp.key_id, sig_b64=sign_bytes(kp.private_key, canonical))
        for kp in keypairs
    )
    # Round-trip canonical JSON so envelope.signed matches JSON-wire representations.
    normalized = json.loads(canonical.decode("utf-8"))
    return SignedEnvelope(signed=normalized, signatures=sigs)


# ---------------------------------------------------------------------------
# SemVer & Safe Relative Path Helpers
# ---------------------------------------------------------------------------


def parse_semver(version: str) -> tuple[int, int, int]:
    """Parse MAJOR.MINOR.PATCH SemVer string into an integer tuple."""
    match = _SEMVER_RE.match(version.strip())
    if not match:
        raise ValueError(f"Invalid SemVer string: {version!r}")
    return int(match.group(1)), int(match.group(2)), int(match.group(3))


def is_version_at_least(current: str, minimum: str) -> bool:
    """Return True if current SemVer >= minimum SemVer."""
    return parse_semver(current) >= parse_semver(minimum)


def validate_bundle_relpath(path: str) -> str:
    """Validate and enforce safe POSIX relative path inside a control-plane bundle."""
    if not path or "\x00" in path:
        raise BundleIntegrityError(f"Invalid empty or NUL bundle path: {path!r}")
    if path.startswith("/") or "\\" in path:
        raise BundleIntegrityError(f"Absolute or backslash bundle path forbidden: {path!r}")
    if path.startswith("./") or "//" in path:
        raise BundleIntegrityError(f"Non-canonical bundle path forbidden: {path!r}")
    parts = path.split("/")
    for part in parts:
        if part in ("", ".", ".."):
            raise BundleIntegrityError(f"Path traversal or empty segment forbidden: {path!r}")
    return path


# ---------------------------------------------------------------------------
# TUF-Lite Verification Engine
# ---------------------------------------------------------------------------


def _verify_role_signatures(
    envelope: SignedEnvelope,
    keys: Mapping[str, KeyEntry],
    role_threshold: RoleThreshold,
    role: TufRole,
    revoked_ids: set[str],
    now: datetime,
) -> list[str]:
    canonical = canonical_json_bytes(envelope.signed)
    allowed_ids = set(role_threshold.key_ids)
    valid_key_ids: list[str] = []
    seen_ids: set[str] = set()
    saw_revoked = False

    for sig in envelope.signatures:
        if sig.key_id in seen_ids:
            continue
        seen_ids.add(sig.key_id)
        if sig.key_id not in allowed_ids:
            continue
        entry = keys.get(sig.key_id)
        if entry is None or entry.role != role:
            continue
        if sig.key_id in revoked_ids or entry.revoked:
            saw_revoked = True
            continue
        if entry.expires_at is not None and _ensure_utc(entry.expires_at) <= now:
            continue
        if verify_signature_bytes(entry.public_key_b64, canonical, sig.sig_b64):
            valid_key_ids.append(sig.key_id)

    if len(valid_key_ids) < role_threshold.threshold:
        if saw_revoked:
            raise BundleRevokedKeyError(
                f"Role {role!r} signature relies on revoked key(s); "
                f"verified {len(valid_key_ids)}/{role_threshold.threshold}"
            )
        raise BundleSignatureError(
            f"Role {role!r} threshold not met: verified "
            f"{len(valid_key_ids)}/{role_threshold.threshold}"
        )
    return valid_key_ids


def _collect_revoked_ids(root: RootMeta) -> set[str]:
    revoked = set(root.revoked_key_ids)
    for key_id, entry in root.keys.items():
        if entry.revoked:
            revoked.add(key_id)
    return revoked


def _check_freshness(
    issued_at: datetime,
    expires_at: datetime,
    now: datetime,
    *,
    label: str,
    max_clock_skew: timedelta,
) -> None:
    issued_utc = _ensure_utc(issued_at)
    expires_utc = _ensure_utc(expires_at)
    if expires_utc <= issued_utc:
        raise BundleIntegrityError(f"{label} expires_at must be after issued_at")
    if issued_utc > now + max_clock_skew:
        raise BundleIntegrityError(f"{label} issued_at is in the future beyond clock skew")
    if expires_utc <= now:
        raise BundleExpiredError(f"{label} expired at {expires_utc.isoformat()}")


def verify_root_update(
    trusted_root: RootMeta,
    candidate_envelope: SignedEnvelope,
    *,
    expected_tenant_id: str,
    expected_environment: Environment,
    current_verified_root_version: int | None = None,
    now: datetime | None = None,
    max_clock_skew: timedelta = DEFAULT_MAX_CLOCK_SKEW,
) -> RootMeta:
    """Verify a root.json update signed by the pinned trusted root (and self-signed on rotation)."""
    ref_now = _ensure_utc(now or datetime.now(UTC))
    if trusted_root.tenant_id != expected_tenant_id:
        raise BundleScopeMismatchError("Trusted root tenant_id mismatch")
    if trusted_root.environment != expected_environment:
        raise BundleScopeMismatchError("Trusted root environment mismatch")

    try:
        candidate = RootMeta.model_validate(candidate_envelope.signed)
    except ValidationError as exc:
        raise BundleIntegrityError(f"Invalid root metadata schema: {exc}") from exc

    if candidate.tenant_id != expected_tenant_id:
        raise BundleScopeMismatchError(
            f"Root tenant_id mismatch: got {candidate.tenant_id!r}, expected {expected_tenant_id!r}"
        )
    if candidate.environment != expected_environment:
        raise BundleScopeMismatchError(
            f"Root environment mismatch: got {candidate.environment!r}, expected {expected_environment!r}"
        )

    floor = (
        trusted_root.root_version
        if current_verified_root_version is None
        else max(trusted_root.root_version, current_verified_root_version)
    )
    if candidate.root_version < floor:
        raise BundleRollbackError(
            f"Root rollback detected: {candidate.root_version} < {floor}"
        )

    # First verify authorization from the previously pinned trusted root.
    old_revoked = _collect_revoked_ids(trusted_root)
    old_root_role = trusted_root.roles.get("root")
    if old_root_role is None:
        raise BundleIntegrityError("Trusted root missing 'root' role definition")
    _verify_role_signatures(
        candidate_envelope,
        trusted_root.keys,
        old_root_role,
        "root",
        old_revoked,
        ref_now,
    )

    # On root version bump, require the new root to satisfy its own root threshold too.
    new_revoked = _collect_revoked_ids(candidate)
    new_root_role = candidate.roles.get("root")
    if new_root_role is None:
        raise BundleIntegrityError("Candidate root missing 'root' role definition")
    if candidate.root_version > trusted_root.root_version:
        _verify_role_signatures(
            candidate_envelope,
            candidate.keys,
            new_root_role,
            "root",
            new_revoked,
            ref_now,
        )

    for required_role in ("root", "targets", "timestamp"):
        if required_role not in candidate.roles:
            raise BundleIntegrityError(f"Root metadata missing role {required_role!r}")

    _check_freshness(
        candidate.issued_at,
        candidate.expires_at,
        ref_now,
        label="root.json",
        max_clock_skew=max_clock_skew,
    )
    return candidate


def verify_tuf_lite_bundle(
    payload: ControlPlaneBundlePayload,
    trusted_root: RootMeta,
    *,
    current_daemon_version: str,
    expected_tenant_id: str,
    expected_environment: Environment,
    current_verified_bundle_version: int = 0,
    current_verified_root_version: int | None = None,
    current_verified_timestamp_version: int = 0,
    now: datetime | None = None,
    max_clock_skew: timedelta = DEFAULT_MAX_CLOCK_SKEW,
) -> VerifiedBundle:
    """Verify full TUF-Lite root -> timestamp -> manifest -> exact file set."""
    ref_now = _ensure_utc(now or datetime.now(UTC))

    # 1. Verify root chain (supports seamless key rotation & revocation).
    active_root = verify_root_update(
        trusted_root,
        payload.root,
        expected_tenant_id=expected_tenant_id,
        expected_environment=expected_environment,
        current_verified_root_version=current_verified_root_version,
        now=ref_now,
        max_clock_skew=max_clock_skew,
    )
    revoked_ids = _collect_revoked_ids(active_root)

    # 2. Verify short-lived timestamp.json.
    _verify_role_signatures(
        payload.timestamp,
        active_root.keys,
        active_root.roles["timestamp"],
        "timestamp",
        revoked_ids,
        ref_now,
    )
    try:
        timestamp = TimestampMeta.model_validate(payload.timestamp.signed)
    except ValidationError as exc:
        raise BundleIntegrityError(f"Invalid timestamp metadata schema: {exc}") from exc

    if timestamp.tenant_id != expected_tenant_id:
        raise BundleScopeMismatchError("Timestamp tenant_id mismatch")
    if timestamp.environment != expected_environment:
        raise BundleScopeMismatchError("Timestamp environment mismatch")
    if timestamp.root_version != active_root.root_version:
        raise BundleIntegrityError(
            f"Timestamp root_version {timestamp.root_version} != active root {active_root.root_version}"
        )
    if timestamp.timestamp_version < current_verified_timestamp_version:
        raise BundleRollbackError(
            f"Timestamp rollback detected: {timestamp.timestamp_version} < {current_verified_timestamp_version}"
        )
    if timestamp.bundle_version < current_verified_bundle_version:
        raise BundleRollbackError(
            f"Bundle rollback detected via timestamp: {timestamp.bundle_version} < {current_verified_bundle_version}"
        )
    _check_freshness(
        timestamp.issued_at,
        timestamp.expires_at,
        ref_now,
        label="timestamp.json",
        max_clock_skew=max_clock_skew,
    )

    # 3. Verify timestamp pins exact manifest digest & byte size.
    manifest_bytes = canonical_json_bytes(payload.manifest.signed)
    actual_manifest_sha = sha256_hex(manifest_bytes)
    if actual_manifest_sha != timestamp.manifest_sha256:
        raise BundleIntegrityError(
            f"Manifest SHA-256 mismatch: expected {timestamp.manifest_sha256}, got {actual_manifest_sha}"
        )
    if len(manifest_bytes) != timestamp.manifest_size_bytes:
        raise BundleIntegrityError(
            f"Manifest size mismatch: expected {timestamp.manifest_size_bytes}, got {len(manifest_bytes)}"
        )

    # 4. Verify targets/release signature on manifest.json.
    _verify_role_signatures(
        payload.manifest,
        active_root.keys,
        active_root.roles["targets"],
        "targets",
        revoked_ids,
        ref_now,
    )
    try:
        manifest = BundleManifest.model_validate(payload.manifest.signed)
    except ValidationError as exc:
        raise BundleIntegrityError(f"Invalid manifest metadata schema: {exc}") from exc

    if manifest.tenant_id != expected_tenant_id:
        raise BundleScopeMismatchError("Manifest tenant_id mismatch")
    if manifest.environment != expected_environment:
        raise BundleScopeMismatchError("Manifest environment mismatch")
    if manifest.bundle_version != timestamp.bundle_version:
        raise BundleIntegrityError(
            f"Manifest bundle_version {manifest.bundle_version} != timestamp {timestamp.bundle_version}"
        )
    if manifest.bundle_version < current_verified_bundle_version:
        raise BundleRollbackError(
            f"Bundle rollback detected: {manifest.bundle_version} < {current_verified_bundle_version}"
        )
    try:
        compatible = is_version_at_least(current_daemon_version, manifest.min_daemon_version)
    except ValueError as exc:
        raise IncompatibleDaemonError(f"Invalid SemVer comparison: {exc}") from exc
    if not compatible:
        raise IncompatibleDaemonError(
            f"Daemon version {current_daemon_version} < required min_daemon_version {manifest.min_daemon_version}"
        )
    _check_freshness(
        manifest.issued_at,
        manifest.expires_at,
        ref_now,
        label="manifest.json",
        max_clock_skew=max_clock_skew,
    )

    # 5. Exact file set verification (reject modified, missing, or unexpected extra files).
    expected_paths = {validate_bundle_relpath(p) for p in manifest.files}
    actual_paths = {validate_bundle_relpath(p) for p in payload.files}

    missing = sorted(expected_paths - actual_paths)
    if missing:
        raise BundleIntegrityError(f"Bundle missing declared file(s): {missing}")

    extra = sorted(actual_paths - expected_paths)
    if extra:
        raise BundleIntegrityError(f"Bundle contains unexpected extra file(s): {extra}")

    verified_files: dict[str, bytes] = {}
    for relpath in sorted(expected_paths):
        entry = manifest.files[relpath]
        content = payload.files[relpath]
        if len(content) != entry.size_bytes:
            raise BundleIntegrityError(
                f"File size mismatch for {relpath!r}: expected {entry.size_bytes}, got {len(content)}"
            )
        digest = sha256_hex(content)
        if digest != entry.sha256:
            raise BundleIntegrityError(
                f"File SHA-256 mismatch for {relpath!r}: expected {entry.sha256}, got {digest}"
            )
        verified_files[relpath] = content

    return VerifiedBundle(
        root=active_root,
        manifest=manifest,
        timestamp=timestamp,
        file_contents=verified_files,
        verified_at=ref_now,
    )
