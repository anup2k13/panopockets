"""Dual-key TUF-Lite publisher supporting rotation, revocation, and exact bundle manifests."""

from __future__ import annotations

import json
import os
import stat
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from panopockets.common.crypto import (
    Ed25519KeyPair,
    canonical_json_bytes,
    generate_ed25519_keypair,
    sha256_hex,
    sign_envelope,
    validate_bundle_relpath,
    verify_tuf_lite_bundle,
)
from panopockets.common.models import (
    BundleFileEntry,
    BundleManifest,
    ControlPlaneBundlePayload,
    Environment,
    KeyEntry,
    RoleThreshold,
    RootMeta,
    SignedEnvelope,
    TimestampMeta,
    TufRole,
    VerifiedBundle,
)
from panopockets.common.skill_parser import parse_skill_text

DEFAULT_MIN_DAEMON_VERSION = "0.1.0"
DEFAULT_ROOT_TTL = timedelta(days=365)
DEFAULT_MANIFEST_TTL = timedelta(days=30)
DEFAULT_TIMESTAMP_TTL = timedelta(hours=24)


def _utc_now() -> datetime:
    return datetime.now(UTC)


def _iso_utc(dt: datetime) -> str:
    return dt.astimezone(UTC).isoformat().replace("+00:00", "Z")


@dataclass
class PublishedRelease:
    """Immutable snapshot of a published TUF-Lite bundle release."""

    bundle_version: int
    root_version: int
    timestamp_version: int
    root: SignedEnvelope
    manifest: SignedEnvelope
    timestamp: SignedEnvelope
    files: dict[str, bytes]

    def to_payload(self) -> ControlPlaneBundlePayload:
        return ControlPlaneBundlePayload(
            root=self.root,
            manifest=self.manifest,
            timestamp=self.timestamp,
            files=dict(self.files),
        )


@dataclass
class TUFKeyStore:
    """Manages offline root keys and rotatable targets/timestamp signing keys."""

    tenant_id: str
    environment: Environment
    root_version: int = 1
    keys: dict[str, KeyEntry] = field(default_factory=dict)
    private_keys: dict[str, Ed25519KeyPair] = field(default_factory=dict)
    roles: dict[TufRole, RoleThreshold] = field(default_factory=dict)
    revoked_key_ids: list[str] = field(default_factory=list)
    root_history: dict[int, SignedEnvelope] = field(default_factory=dict)
    # Track previous active root keypairs only long enough to countersign rotations.
    _pending_old_root_signers: list[Ed25519KeyPair] = field(default_factory=list)

    @classmethod
    def initialize(
        cls,
        *,
        tenant_id: str,
        environment: Environment,
        root_threshold: int = 2,
        root_key_count: int = 2,
        now: datetime | None = None,
    ) -> TUFKeyStore:
        """Initialize a fresh dual-key root + rotatable targets + timestamp keystore."""
        if root_threshold < 1 or root_key_count < root_threshold:
            raise ValueError("root_key_count must be >= root_threshold >= 1")
        ts = now or _utc_now()
        store = cls(tenant_id=tenant_id, environment=environment, root_version=1)

        root_ids: list[str] = []
        for idx in range(root_key_count):
            kp = generate_ed25519_keypair(f"root-v1-{idx + 1}-{generate_ed25519_keypair().key_id[:6]}")
            store._register_keypair(kp, role="root", created_at=ts)
            root_ids.append(kp.key_id)

        targets_kp = generate_ed25519_keypair(f"targets-v1-{generate_ed25519_keypair().key_id[:8]}")
        store._register_keypair(targets_kp, role="targets", created_at=ts)

        timestamp_kp = generate_ed25519_keypair(f"timestamp-v1-{generate_ed25519_keypair().key_id[:8]}")
        store._register_keypair(timestamp_kp, role="timestamp", created_at=ts)

        store.roles = {
            "root": RoleThreshold(key_ids=tuple(root_ids), threshold=root_threshold),
            "targets": RoleThreshold(key_ids=(targets_kp.key_id,), threshold=1),
            "timestamp": RoleThreshold(key_ids=(timestamp_kp.key_id,), threshold=1),
        }
        store.sign_current_root(now=ts)
        return store

    def _register_keypair(
        self,
        kp: Ed25519KeyPair,
        *,
        role: TufRole,
        created_at: datetime,
    ) -> None:
        self.keys[kp.key_id] = KeyEntry(
            key_id=kp.key_id,
            keytype="ed25519",
            public_key_b64=kp.public_key_b64,
            role=role,
            created_at=created_at,
        )
        self.private_keys[kp.key_id] = kp

    def active_signers(self, role: TufRole) -> list[Ed25519KeyPair]:
        revoked = set(self.revoked_key_ids)
        threshold_cfg = self.roles[role]
        signers: list[Ed25519KeyPair] = []
        for kid in threshold_cfg.key_ids:
            entry = self.keys.get(kid)
            if entry is None or entry.revoked or kid in revoked:
                continue
            kp = self.private_keys.get(kid)
            if kp is not None:
                signers.append(kp)
        if len(signers) < threshold_cfg.threshold:
            raise RuntimeError(
                f"Insufficient active signers for role {role!r}: "
                f"{len(signers)}/{threshold_cfg.threshold}"
            )
        return signers

    def build_root_meta(
        self,
        *,
        now: datetime | None = None,
        ttl: timedelta = DEFAULT_ROOT_TTL,
    ) -> RootMeta:
        ts = now or _utc_now()
        return RootMeta(
            root_version=self.root_version,
            tenant_id=self.tenant_id,
            environment=self.environment,
            issued_at=ts,
            expires_at=ts + ttl,
            keys=dict(self.keys),
            roles=dict(self.roles),
            revoked_key_ids=tuple(sorted(set(self.revoked_key_ids))),
        )

    def sign_current_root(
        self,
        *,
        now: datetime | None = None,
        ttl: timedelta = DEFAULT_ROOT_TTL,
        additional_signers: list[Ed25519KeyPair] | None = None,
    ) -> SignedEnvelope:
        meta = self.build_root_meta(now=now, ttl=ttl)
        signers_by_id: dict[str, Ed25519KeyPair] = {}
        for kp in self._pending_old_root_signers:
            signers_by_id[kp.key_id] = kp
        for kp in self.active_signers("root"):
            signers_by_id[kp.key_id] = kp
        if additional_signers:
            for kp in additional_signers:
                signers_by_id[kp.key_id] = kp
        envelope = sign_envelope(meta.model_dump(mode="json"), list(signers_by_id.values()))
        self.root_history[self.root_version] = envelope
        self._pending_old_root_signers.clear()
        return envelope

    def current_root_envelope(self) -> SignedEnvelope:
        return self.root_history[self.root_version]

    def current_root_meta(self) -> RootMeta:
        return RootMeta.model_validate(self.current_root_envelope().signed)

    def rotate_key(
        self,
        role: TufRole,
        *,
        revoke_old: bool = False,
        reason: str = "scheduled rotation",
        now: datetime | None = None,
    ) -> list[str]:
        """Rotate signing key(s) for a role, bump root_version, and countersign root.json."""
        ts = now or _utc_now()
        old_role = self.roles[role]
        old_signers = self.active_signers("root")
        new_key_ids: list[str] = []

        if role == "root":
            self._pending_old_root_signers = list(old_signers)
            for idx in range(len(old_role.key_ids)):
                kp = generate_ed25519_keypair(
                    f"root-v{self.root_version + 1}-{idx + 1}-{generate_ed25519_keypair().key_id[:6]}"
                )
                self._register_keypair(kp, role="root", created_at=ts)
                new_key_ids.append(kp.key_id)
            self.roles["root"] = RoleThreshold(
                key_ids=tuple(new_key_ids),
                threshold=old_role.threshold,
            )
        else:
            kp = generate_ed25519_keypair(
                f"{role}-v{self.root_version + 1}-{generate_ed25519_keypair().key_id[:8]}"
            )
            self._register_keypair(kp, role=role, created_at=ts)
            new_key_ids.append(kp.key_id)
            self.roles[role] = RoleThreshold(key_ids=(kp.key_id,), threshold=1)

        if revoke_old:
            for old_id in old_role.key_ids:
                self._mark_revoked(old_id, reason=reason, now=ts)

        self.root_version += 1
        self.sign_current_root(now=ts)
        return new_key_ids

    def _mark_revoked(self, key_id: str, *, reason: str, now: datetime) -> None:
        if key_id not in self.keys:
            raise KeyError(f"Unknown key_id: {key_id!r}")
        entry = self.keys[key_id]
        self.keys[key_id] = entry.model_copy(
            update={
                "revoked": True,
                "revoked_at": now,
                "revocation_reason": reason,
            }
        )
        if key_id not in self.revoked_key_ids:
            self.revoked_key_ids.append(key_id)

    def revoke_key(
        self,
        key_id: str,
        *,
        reason: str = "compromised",
        now: datetime | None = None,
    ) -> SignedEnvelope:
        """Revoke a key_id in a new root_version signed by the active root keys."""
        ts = now or _utc_now()
        old_signers = self.active_signers("root")
        self._mark_revoked(key_id, reason=reason, now=ts)
        self.root_version += 1
        # Keep old active root signers to countersign only if a root key itself was revoked.
        extra = [kp for kp in old_signers if kp.key_id != key_id]
        return self.sign_current_root(now=ts, additional_signers=extra)

    def save_to_dir(self, directory: Path) -> None:
        """Persist keystore JSON to disk with restrictive 0600 permissions on private keys."""
        directory.mkdir(parents=True, exist_ok=True)
        private_payload = {
            "tenant_id": self.tenant_id,
            "environment": self.environment.value,
            "root_version": self.root_version,
            "keys": {kid: entry.model_dump(mode="json") for kid, entry in self.keys.items()},
            "roles": {role: rt.model_dump(mode="json") for role, rt in self.roles.items()},
            "revoked_key_ids": self.revoked_key_ids,
            "private_keys": {
                kid: kp.export_private_key_b64() for kid, kp in self.private_keys.items()
            },
            "root_history": {
                str(ver): env.model_dump(mode="json") for ver, env in self.root_history.items()
            },
        }
        keys_path = directory / "keystore.json"
        keys_path.write_text(json.dumps(private_payload, indent=2, sort_keys=True), encoding="utf-8")
        os.chmod(keys_path, stat.S_IRUSR | stat.S_IWUSR)

        root_path = directory / "root.json"
        root_path.write_text(
            json.dumps(self.current_root_envelope().model_dump(mode="json"), indent=2, sort_keys=True),
            encoding="utf-8",
        )

    @classmethod
    def load_from_dir(cls, directory: Path) -> TUFKeyStore:
        """Load keystore JSON from disk."""
        raw = json.loads((directory / "keystore.json").read_text(encoding="utf-8"))
        store = cls(
            tenant_id=raw["tenant_id"],
            environment=Environment(raw["environment"]),
            root_version=raw["root_version"],
            keys={kid: KeyEntry.model_validate(entry) for kid, entry in raw["keys"].items()},
            private_keys={
                kid: Ed25519KeyPair.from_private_key_b64(kid, priv_b64)
                for kid, priv_b64 in raw["private_keys"].items()
            },
            roles={role: RoleThreshold.model_validate(rt) for role, rt in raw["roles"].items()},
            revoked_key_ids=list(raw.get("revoked_key_ids", [])),
            root_history={
                int(ver): SignedEnvelope.model_validate(env)
                for ver, env in raw["root_history"].items()
            },
        )
        return store


def load_bundle_files(bundle_dir: Path, *, validate_skills: bool = True) -> dict[str, bytes]:
    """Load all files under bundle_dir into a validated POSIX relpath -> bytes map."""
    if not bundle_dir.is_dir():
        raise FileNotFoundError(f"Bundle directory does not exist: {bundle_dir}")
    files: dict[str, bytes] = {}
    for item in sorted(bundle_dir.rglob("*")):
        if item.is_dir():
            continue
        if item.name.startswith("."):
            continue
        relpath = item.relative_to(bundle_dir).as_posix()
        validate_bundle_relpath(relpath)
        data = item.read_bytes()
        if validate_skills and relpath.startswith("skills/") and relpath.endswith(".md"):
            parse_skill_text(data.decode("utf-8"), source_path=relpath)
        files[relpath] = data
    if not files:
        raise ValueError(f"Bundle directory {bundle_dir} contains no files")
    return files


class TUFLitePublisher:
    """Publishes signed TUF-Lite control-plane bundle releases with version history."""

    def __init__(self, keystore: TUFKeyStore) -> None:
        self.keystore = keystore
        self._next_bundle_version = 1
        self._next_timestamp_version = 1
        self.releases: dict[int, PublishedRelease] = {}
        self.latest_bundle_version: int = 0

    def publish_files(
        self,
        files: dict[str, bytes],
        *,
        bundle_version: int | None = None,
        min_daemon_version: str = DEFAULT_MIN_DAEMON_VERSION,
        pinned_artifacts: dict[str, str] | None = None,
        now: datetime | None = None,
        manifest_ttl: timedelta = DEFAULT_MANIFEST_TTL,
        timestamp_ttl: timedelta = DEFAULT_TIMESTAMP_TTL,
        validate_skills: bool = True,
    ) -> PublishedRelease:
        """Sign manifest.json and timestamp.json over an exact validated file map."""
        ts = now or _utc_now()
        if not files:
            raise ValueError("Cannot publish an empty bundle")

        normalized_files: dict[str, bytes] = {}
        file_entries: dict[str, BundleFileEntry] = {}
        for relpath, content in sorted(files.items()):
            safe_path = validate_bundle_relpath(relpath)
            if validate_skills and safe_path.startswith("skills/") and safe_path.endswith(".md"):
                parse_skill_text(content.decode("utf-8"), source_path=safe_path)
            normalized_files[safe_path] = content
            file_entries[safe_path] = BundleFileEntry(
                sha256=sha256_hex(content),
                size_bytes=len(content),
            )

        version = bundle_version if bundle_version is not None else self._next_bundle_version
        if version < 1:
            raise ValueError("bundle_version must be >= 1")
        if version >= self._next_bundle_version:
            self._next_bundle_version = version + 1

        manifest = BundleManifest(
            bundle_version=version,
            min_daemon_version=min_daemon_version,
            tenant_id=self.keystore.tenant_id,
            environment=self.keystore.environment,
            issued_at=ts,
            expires_at=ts + manifest_ttl,
            files=file_entries,
            pinned_artifacts=dict(pinned_artifacts or {}),
        )
        manifest_envelope = sign_envelope(
            manifest.model_dump(mode="json"),
            self.keystore.active_signers("targets"),
        )
        manifest_bytes = canonical_json_bytes(manifest_envelope.signed)

        ts_version = self._next_timestamp_version
        self._next_timestamp_version += 1
        timestamp = TimestampMeta(
            timestamp_version=ts_version,
            bundle_version=version,
            manifest_sha256=sha256_hex(manifest_bytes),
            manifest_size_bytes=len(manifest_bytes),
            root_version=self.keystore.root_version,
            tenant_id=self.keystore.tenant_id,
            environment=self.keystore.environment,
            issued_at=ts,
            expires_at=ts + timestamp_ttl,
        )
        timestamp_envelope = sign_envelope(
            timestamp.model_dump(mode="json"),
            self.keystore.active_signers("timestamp"),
        )

        release = PublishedRelease(
            bundle_version=version,
            root_version=self.keystore.root_version,
            timestamp_version=ts_version,
            root=self.keystore.current_root_envelope(),
            manifest=manifest_envelope,
            timestamp=timestamp_envelope,
            files=normalized_files,
        )
        self.releases[version] = release
        if version >= self.latest_bundle_version:
            self.latest_bundle_version = version
        return release

    def publish_directory(
        self,
        bundle_dir: Path,
        *,
        bundle_version: int | None = None,
        min_daemon_version: str = DEFAULT_MIN_DAEMON_VERSION,
        pinned_artifacts: dict[str, str] | None = None,
        now: datetime | None = None,
        manifest_ttl: timedelta = DEFAULT_MANIFEST_TTL,
        timestamp_ttl: timedelta = DEFAULT_TIMESTAMP_TTL,
    ) -> PublishedRelease:
        """Load, validate, and publish a bundle directory."""
        files = load_bundle_files(bundle_dir, validate_skills=True)
        return self.publish_files(
            files,
            bundle_version=bundle_version,
            min_daemon_version=min_daemon_version,
            pinned_artifacts=pinned_artifacts,
            now=now,
            manifest_ttl=manifest_ttl,
            timestamp_ttl=timestamp_ttl,
            validate_skills=False,
        )

    def resign_timestamp(
        self,
        bundle_version: int,
        *,
        issued_at: datetime | None = None,
        expires_at: datetime | None = None,
        ttl: timedelta = DEFAULT_TIMESTAMP_TTL,
    ) -> SignedEnvelope:
        """Re-sign timestamp.json for an existing release (used for refresh or expiry testing)."""
        release = self.releases[bundle_version]
        ts_issued = issued_at or _utc_now()
        ts_expires = expires_at if expires_at is not None else ts_issued + ttl
        manifest_bytes = canonical_json_bytes(release.manifest.signed)
        ts_version = self._next_timestamp_version
        self._next_timestamp_version += 1
        meta = TimestampMeta(
            timestamp_version=ts_version,
            bundle_version=bundle_version,
            manifest_sha256=sha256_hex(manifest_bytes),
            manifest_size_bytes=len(manifest_bytes),
            root_version=self.keystore.root_version,
            tenant_id=self.keystore.tenant_id,
            environment=self.keystore.environment,
            issued_at=ts_issued,
            expires_at=ts_expires,
        )
        return sign_envelope(
            meta.model_dump(mode="json"),
            self.keystore.active_signers("timestamp"),
        )

    def latest_release(self) -> PublishedRelease:
        if self.latest_bundle_version not in self.releases:
            raise RuntimeError("No control-plane bundle has been published yet")
        return self.releases[self.latest_bundle_version]

    def export_release(self, release: PublishedRelease, output_dir: Path) -> Path:
        """Write root.json, manifest.json, timestamp.json, and files/ to output_dir."""
        output_dir.mkdir(parents=True, exist_ok=True)
        (output_dir / "root.json").write_text(
            json.dumps(release.root.model_dump(mode="json"), indent=2, sort_keys=True),
            encoding="utf-8",
        )
        (output_dir / "manifest.json").write_text(
            json.dumps(release.manifest.model_dump(mode="json"), indent=2, sort_keys=True),
            encoding="utf-8",
        )
        (output_dir / "timestamp.json").write_text(
            json.dumps(release.timestamp.model_dump(mode="json"), indent=2, sort_keys=True),
            encoding="utf-8",
        )
        files_root = output_dir / "files"
        for relpath, content in sorted(release.files.items()):
            safe_rel = validate_bundle_relpath(relpath)
            target = files_root / safe_rel
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(content)
        return output_dir


def load_release_from_dir(release_dir: Path) -> ControlPlaneBundlePayload:
    """Load an exported release directory into a ControlPlaneBundlePayload."""
    root = SignedEnvelope.model_validate_json((release_dir / "root.json").read_text(encoding="utf-8"))
    manifest = SignedEnvelope.model_validate_json(
        (release_dir / "manifest.json").read_text(encoding="utf-8")
    )
    timestamp = SignedEnvelope.model_validate_json(
        (release_dir / "timestamp.json").read_text(encoding="utf-8")
    )
    files_dir = release_dir / "files"
    files: dict[str, bytes] = {}
    if files_dir.is_dir():
        for item in sorted(files_dir.rglob("*")):
            if item.is_dir():
                continue
            rel = item.relative_to(files_dir).as_posix()
            validate_bundle_relpath(rel)
            files[rel] = item.read_bytes()
    return ControlPlaneBundlePayload(root=root, manifest=manifest, timestamp=timestamp, files=files)


def verify_release_dir(
    release_dir: Path,
    pinned_root_path: Path,
    *,
    daemon_version: str = DEFAULT_MIN_DAEMON_VERSION,
    expected_tenant_id: str,
    expected_environment: Environment,
    current_verified_bundle_version: int = 0,
    now: datetime | None = None,
) -> VerifiedBundle:
    """Verify an exported release directory against a pinned root.json file."""
    pinned_env = SignedEnvelope.model_validate_json(pinned_root_path.read_text(encoding="utf-8"))
    trusted_root = RootMeta.model_validate(pinned_env.signed)
    payload = load_release_from_dir(release_dir)
    return verify_tuf_lite_bundle(
        payload,
        trusted_root,
        current_daemon_version=daemon_version,
        expected_tenant_id=expected_tenant_id,
        expected_environment=expected_environment,
        current_verified_bundle_version=current_verified_bundle_version,
        now=now,
    )


def build_control_plane_metadata_summary(release: PublishedRelease) -> dict[str, Any]:
    """Return non-secret summary metadata for diagnostics and server state."""
    manifest = BundleManifest.model_validate(release.manifest.signed)
    timestamp = TimestampMeta.model_validate(release.timestamp.signed)
    return {
        "bundle_version": release.bundle_version,
        "root_version": release.root_version,
        "timestamp_version": release.timestamp_version,
        "file_count": len(release.files),
        "min_daemon_version": manifest.min_daemon_version,
        "timestamp_expires_at": _iso_utc(timestamp.expires_at),
        "manifest_expires_at": _iso_utc(manifest.expires_at),
    }
