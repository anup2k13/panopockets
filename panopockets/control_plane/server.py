"""Local TUF-Lite Control Plane HTTP server with fault-injection endpoints for testing."""

from __future__ import annotations

import base64
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException, Response
from pydantic import BaseModel, ConfigDict, Field

from panopockets.common.crypto import (
    BundleIntegrityError,
    canonical_json_bytes,
    sha256_hex,
    sign_envelope,
    validate_bundle_relpath,
)
from panopockets.common.models import SignedEnvelope, TimestampMeta, TufRole
from panopockets.control_plane.tuf_signer import (
    PublishedRelease,
    TUFLitePublisher,
    build_control_plane_metadata_summary,
)


class _TamperFileRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    path: str = Field(min_length=1)
    append_text: str = "\n# TAMPERED\n"


class _ExtraFileRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    path: str = Field(default="rogue_extra.md", min_length=1)
    content: str = "rogue unapproved content\n"


class _MissingFileRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    path: str = Field(min_length=1)


class _RollbackRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    bundle_version: int = Field(ge=1)


class _ExpireTimestampRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    hours_ago: int = Field(default=48, ge=1, le=720)


class _RevokeKeyRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    key_id: str = Field(min_length=1)
    reason: str = "fault-injection revocation"
    keep_signing_with_revoked: bool = False


class _RotateKeyRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    role: TufRole = "targets"
    revoke_old: bool = False
    reason: str = "fault-injection rotation"


class _PublishDirRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    bundle_dir: str = Field(min_length=1)
    min_daemon_version: str = "0.1.0"


@dataclass
class _FaultState:
    rollback_version: int | None = None
    tampered_files: dict[str, bytes] = field(default_factory=dict)
    extra_files: dict[str, bytes] = field(default_factory=dict)
    missing_files: set[str] = field(default_factory=set)
    override_timestamp: SignedEnvelope | None = None
    override_manifest: SignedEnvelope | None = None
    override_root: SignedEnvelope | None = None

    def clear(self) -> None:
        self.rollback_version = None
        self.tampered_files.clear()
        self.extra_files.clear()
        self.missing_files.clear()
        self.override_timestamp = None
        self.override_manifest = None
        self.override_root = None

    def active_summary(self) -> dict[str, Any]:
        return {
            "rollback_version": self.rollback_version,
            "tampered_files": sorted(self.tampered_files.keys()),
            "extra_files": sorted(self.extra_files.keys()),
            "missing_files": sorted(self.missing_files),
            "override_timestamp": self.override_timestamp is not None,
            "override_manifest": self.override_manifest is not None,
            "override_root": self.override_root is not None,
        }


def _resolve_active_release(
    publisher: TUFLitePublisher,
    faults: _FaultState,
) -> tuple[SignedEnvelope, SignedEnvelope, SignedEnvelope, dict[str, bytes]]:
    base: PublishedRelease
    if faults.rollback_version is not None:
        if faults.rollback_version not in publisher.releases:
            raise HTTPException(status_code=404, detail="Rollback version not found")
        base = publisher.releases[faults.rollback_version]
    else:
        base = publisher.latest_release()

    root_env = faults.override_root or base.root
    manifest_env = faults.override_manifest or base.manifest
    timestamp_env = faults.override_timestamp or base.timestamp

    files = dict(base.files)
    for rel in faults.missing_files:
        files.pop(rel, None)
    for rel, content in faults.tampered_files.items():
        if rel in files:
            files[rel] = content
    for rel, content in faults.extra_files.items():
        files[rel] = content

    return root_env, manifest_env, timestamp_env, files


def create_control_plane_app(
    publisher: TUFLitePublisher,
    *,
    initial_bundle_dir: Path | None = None,
    enable_fault_injection: bool = True,
) -> FastAPI:
    """Create the FastAPI Control Plane server serving TUF-Lite signed bundles."""
    if initial_bundle_dir is not None and publisher.latest_bundle_version == 0:
        publisher.publish_directory(initial_bundle_dir)

    faults = _FaultState()
    app = FastAPI(title="PanoPockets Control Plane (TUF-Lite)", version="0.1.0")

    @app.get("/health")
    async def health() -> dict[str, Any]:
        return {
            "status": "ok",
            "tenant_id": publisher.keystore.tenant_id,
            "environment": publisher.keystore.environment.value,
            "latest_bundle_version": publisher.latest_bundle_version,
            "root_version": publisher.keystore.root_version,
            "fault_injection_enabled": enable_fault_injection,
        }

    @app.get("/v1/root.json")
    async def get_root() -> dict[str, Any]:
        root_env, _, _, _ = _resolve_active_release(publisher, faults)
        return root_env.model_dump(mode="json")

    @app.get("/v1/roots/{version}.json")
    async def get_root_version(version: int) -> dict[str, Any]:
        env = publisher.keystore.root_history.get(version)
        if env is None:
            raise HTTPException(status_code=404, detail=f"root version {version} not found")
        return env.model_dump(mode="json")

    @app.get("/v1/manifest.json")
    async def get_manifest() -> dict[str, Any]:
        _, manifest_env, _, _ = _resolve_active_release(publisher, faults)
        return manifest_env.model_dump(mode="json")

    @app.get("/v1/timestamp.json")
    async def get_timestamp() -> dict[str, Any]:
        _, _, timestamp_env, _ = _resolve_active_release(publisher, faults)
        return timestamp_env.model_dump(mode="json")

    @app.get("/v1/files/{relpath:path}")
    async def get_file(relpath: str) -> Response:
        try:
            safe_rel = validate_bundle_relpath(relpath)
        except BundleIntegrityError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        _, _, _, files = _resolve_active_release(publisher, faults)
        content = files.get(safe_rel)
        if content is None:
            raise HTTPException(status_code=404, detail=f"Bundle file not found: {safe_rel}")
        return Response(content=content, media_type="application/octet-stream")

    @app.get("/v1/bundle")
    async def get_bundle() -> dict[str, Any]:
        root_env, manifest_env, timestamp_env, files = _resolve_active_release(publisher, faults)
        return {
            "root": root_env.model_dump(mode="json"),
            "manifest": manifest_env.model_dump(mode="json"),
            "timestamp": timestamp_env.model_dump(mode="json"),
            "files_b64": {
                rel: base64.b64encode(data).decode("ascii")
                for rel, data in sorted(files.items())
            },
        }

    if enable_fault_injection:

        @app.get("/_admin/state")
        async def admin_state() -> dict[str, Any]:
            latest = publisher.latest_release()
            return {
                "latest": build_control_plane_metadata_summary(latest),
                "available_versions": sorted(publisher.releases.keys()),
                "revoked_key_ids": sorted(set(publisher.keystore.revoked_key_ids)),
                "faults": faults.active_summary(),
            }

        @app.post("/_admin/publish")
        async def admin_publish(req: _PublishDirRequest) -> dict[str, Any]:
            release = publisher.publish_directory(
                Path(req.bundle_dir),
                min_daemon_version=req.min_daemon_version,
            )
            faults.clear()
            return build_control_plane_metadata_summary(release)

        @app.post("/_admin/faults/tamper-file")
        async def fault_tamper_file(req: _TamperFileRequest) -> dict[str, Any]:
            try:
                safe_rel = validate_bundle_relpath(req.path)
            except BundleIntegrityError as exc:
                raise HTTPException(status_code=400, detail=str(exc)) from exc
            latest = publisher.latest_release()
            if safe_rel not in latest.files:
                raise HTTPException(status_code=404, detail=f"Unknown bundle file: {safe_rel}")
            faults.tampered_files[safe_rel] = latest.files[safe_rel] + req.append_text.encode("utf-8")
            return {"status": "fault_applied", "faults": faults.active_summary()}

        @app.post("/_admin/faults/extra-file")
        async def fault_extra_file(req: _ExtraFileRequest) -> dict[str, Any]:
            try:
                safe_rel = validate_bundle_relpath(req.path)
            except BundleIntegrityError as exc:
                raise HTTPException(status_code=400, detail=str(exc)) from exc
            faults.extra_files[safe_rel] = req.content.encode("utf-8")
            return {"status": "fault_applied", "faults": faults.active_summary()}

        @app.post("/_admin/faults/missing-file")
        async def fault_missing_file(req: _MissingFileRequest) -> dict[str, Any]:
            try:
                safe_rel = validate_bundle_relpath(req.path)
            except BundleIntegrityError as exc:
                raise HTTPException(status_code=400, detail=str(exc)) from exc
            faults.missing_files.add(safe_rel)
            return {"status": "fault_applied", "faults": faults.active_summary()}

        @app.post("/_admin/faults/rollback")
        async def fault_rollback(req: _RollbackRequest) -> dict[str, Any]:
            if req.bundle_version not in publisher.releases:
                raise HTTPException(
                    status_code=404,
                    detail=f"Bundle version {req.bundle_version} not in history",
                )
            faults.rollback_version = req.bundle_version
            return {"status": "fault_applied", "faults": faults.active_summary()}

        @app.post("/_admin/faults/expire-timestamp")
        async def fault_expire_timestamp(req: _ExpireTimestampRequest) -> dict[str, Any]:
            latest = publisher.latest_release()
            now = datetime.now(UTC)
            expired_at = now - timedelta(hours=req.hours_ago)
            issued_at = expired_at - timedelta(hours=24)
            faults.override_timestamp = publisher.resign_timestamp(
                latest.bundle_version,
                issued_at=issued_at,
                expires_at=expired_at,
            )
            return {
                "status": "fault_applied",
                "expired_at": expired_at.isoformat(),
                "faults": faults.active_summary(),
            }

        @app.post("/_admin/faults/revoke-key")
        async def fault_revoke_key(req: _RevokeKeyRequest) -> dict[str, Any]:
            if req.key_id not in publisher.keystore.keys:
                raise HTTPException(status_code=404, detail=f"Unknown key_id: {req.key_id}")
            revoked_role = publisher.keystore.keys[req.key_id].role
            new_root = publisher.keystore.revoke_key(req.key_id, reason=req.reason)
            faults.override_root = new_root
            if req.keep_signing_with_revoked and revoked_role in ("targets", "timestamp"):
                latest = publisher.latest_release()
                revoked_kp = publisher.keystore.private_keys[req.key_id]
                if revoked_role == "targets":
                    # Re-sign timestamp under the active timestamp key so it references
                    # the new root_version, allowing verification to reach targets check.
                    faults.override_timestamp = publisher.resign_timestamp(latest.bundle_version)
                    faults.override_manifest = sign_envelope(
                        latest.manifest.signed,
                        [revoked_kp],
                    )
                else:
                    manifest_bytes = canonical_json_bytes(latest.manifest.signed)
                    now = datetime.now(UTC)
                    meta = TimestampMeta(
                        timestamp_version=latest.timestamp_version + 1,
                        bundle_version=latest.bundle_version,
                        manifest_sha256=sha256_hex(manifest_bytes),
                        manifest_size_bytes=len(manifest_bytes),
                        root_version=publisher.keystore.root_version,
                        tenant_id=publisher.keystore.tenant_id,
                        environment=publisher.keystore.environment,
                        issued_at=now,
                        expires_at=now + timedelta(hours=24),
                    )
                    faults.override_timestamp = sign_envelope(
                        meta.model_dump(mode="json"),
                        [revoked_kp],
                    )
            return {
                "status": "fault_applied",
                "root_version": publisher.keystore.root_version,
                "revoked_key_id": req.key_id,
                "faults": faults.active_summary(),
            }

        @app.post("/_admin/faults/rotate-key")
        async def fault_rotate_key(req: _RotateKeyRequest) -> dict[str, Any]:
            new_ids = publisher.keystore.rotate_key(
                req.role,
                revoke_old=req.revoke_old,
                reason=req.reason,
            )
            latest = publisher.latest_release()
            republished = publisher.publish_files(
                latest.files,
                bundle_version=latest.bundle_version + 1,
                validate_skills=False,
            )
            faults.clear()
            return {
                "status": "rotated_and_republished",
                "role": req.role,
                "new_key_ids": new_ids,
                "release": build_control_plane_metadata_summary(republished),
            }

        @app.post("/_admin/faults/reset")
        async def fault_reset() -> dict[str, Any]:
            faults.clear()
            return {"status": "reset", "faults": faults.active_summary()}

    return app
