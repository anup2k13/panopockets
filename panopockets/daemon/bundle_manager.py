"""TUF-Lite BundleManager and ControlPlaneProvider implementations."""

from __future__ import annotations

import asyncio
import base64
import copy
import json
import logging
import os
import stat
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx
import yaml

from panopockets.common.crypto import (
    BundleExpiredError,
    BundleVerificationError,
    verify_tuf_lite_bundle,
)
from panopockets.common.models import (
    ControlPlaneBundlePayload,
    Environment,
    OfflineMode,
    ParsedSkill,
    RootMeta,
    SignedEnvelope,
    VerifiedBundle,
)
from panopockets.common.skill_parser import SkillParseError, parse_skill_text
from panopockets.common.tls import inject_corporate_tls

logger = logging.getLogger(__name__)


class OfflineReadOnlyError(RuntimeError):
    """Raised when a mutating, LLM-tool, or escalation operation runs in read_only_offline mode."""


class HttpControlPlaneProvider:
    """HTTP client implementing ControlPlaneProvider over corporate truststore TLS."""

    def __init__(
        self,
        base_url: str,
        *,
        timeout_seconds: float = 10.0,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        inject_corporate_tls()
        self._base_url = base_url.rstrip("/")
        self._timeout_seconds = timeout_seconds
        self._transport = transport

    def _client(self) -> httpx.AsyncClient:
        return httpx.AsyncClient(
            base_url=self._base_url,
            timeout=self._timeout_seconds,
            transport=self._transport,
        )

    async def fetch_bundle(
        self,
        *,
        current_bundle_version: int = 0,
        current_root_version: int = 0,
    ) -> ControlPlaneBundlePayload:
        params = {
            "current_bundle_version": current_bundle_version,
            "current_root_version": current_root_version,
        }
        async with self._client() as client:
            resp = await client.get("/v1/bundle", params=params)
            resp.raise_for_status()
            data = resp.json()
        return ControlPlaneBundlePayload(
            root=SignedEnvelope.model_validate(data["root"]),
            manifest=SignedEnvelope.model_validate(data["manifest"]),
            timestamp=SignedEnvelope.model_validate(data["timestamp"]),
            files={
                rel: base64.b64decode(b64_data)
                for rel, b64_data in data["files_b64"].items()
            },
        )

    async def fetch_root(self, *, from_version: int) -> SignedEnvelope | None:
        async with self._client() as client:
            resp = await client.get("/v1/root.json")
            if resp.status_code == 404:
                return None
            resp.raise_for_status()
            env = SignedEnvelope.model_validate(resp.json())
        root_version = int(env.signed.get("root_version", 0))
        if root_version > from_version:
            return env
        return None

    def get_endpoint_info(self) -> dict[str, Any]:
        return {"base_url": self._base_url, "transport": "http"}


class StaticControlPlaneProvider:
    """In-memory ControlPlaneProvider useful for tests and local sandboxes."""

    def __init__(self, payload: ControlPlaneBundlePayload | None = None) -> None:
        self._payload = payload

    def set_payload(self, payload: ControlPlaneBundlePayload) -> None:
        self._payload = payload

    async def fetch_bundle(
        self,
        *,
        current_bundle_version: int = 0,
        current_root_version: int = 0,
    ) -> ControlPlaneBundlePayload:
        del current_bundle_version, current_root_version
        if self._payload is None:
            raise ConnectionError("No static bundle payload configured")
        return self._payload

    async def fetch_root(self, *, from_version: int) -> SignedEnvelope | None:
        if self._payload is None:
            return None
        if int(self._payload.root.signed.get("root_version", 0)) > from_version:
            return self._payload.root
        return None

    def get_endpoint_info(self) -> dict[str, Any]:
        return {"base_url": "in-memory://static", "transport": "memory"}


@dataclass
class _ActiveBundleSnapshot:
    verified: VerifiedBundle
    skills: dict[str, ParsedSkill]
    configs: dict[str, dict[str, Any]]
    texts: dict[str, str]
    activated_at: datetime = field(default_factory=lambda: datetime.now(UTC))


def _ensure_utc(dt: datetime) -> datetime:
    return dt.replace(tzinfo=UTC) if dt.tzinfo is None else dt.astimezone(UTC)


def load_pinned_root_meta(root_path: Path) -> RootMeta:
    """Load a pinned public root.json (SignedEnvelope or raw RootMeta) from disk."""
    raw = json.loads(root_path.expanduser().read_text(encoding="utf-8"))
    if isinstance(raw, dict) and "signed" in raw and "signatures" in raw:
        env = SignedEnvelope.model_validate(raw)
        return RootMeta.model_validate(env.signed)
    return RootMeta.model_validate(raw)


def _parse_bundle_contents(
    verified: VerifiedBundle,
) -> tuple[dict[str, ParsedSkill], dict[str, dict[str, Any]], dict[str, str]]:
    skills: dict[str, ParsedSkill] = {}
    configs: dict[str, dict[str, Any]] = {}
    texts: dict[str, str] = {}

    for relpath, raw in sorted(verified.file_contents.items()):
        text = raw.decode("utf-8")
        if relpath.startswith("skills/") and relpath.endswith(".md"):
            try:
                parsed = parse_skill_text(text, source_path=relpath)
            except SkillParseError as exc:
                raise BundleVerificationError(f"Invalid skill {relpath!r} in bundle: {exc}") from exc
            skills[parsed.manifest.dataset_id] = parsed
        elif relpath.endswith((".yaml", ".yml")):
            try:
                loaded = yaml.safe_load(text)
            except yaml.YAMLError as exc:
                raise BundleVerificationError(f"Invalid YAML {relpath!r} in bundle: {exc}") from exc
            if not isinstance(loaded, dict):
                raise BundleVerificationError(f"Config YAML {relpath!r} must be a mapping")
            configs[relpath] = loaded
        elif relpath.endswith(".md"):
            texts[relpath] = text

    return skills, configs, texts


class BundleManager:
    """Verifies, atomically swaps, and lease-monitors TUF-Lite control-plane bundles."""

    def __init__(
        self,
        *,
        trusted_root: RootMeta,
        current_daemon_version: str = "0.1.0",
        expected_tenant_id: str,
        expected_environment: Environment,
        provider: HttpControlPlaneProvider | StaticControlPlaneProvider | Any | None = None,
        state_path: Path | None = None,
    ) -> None:
        self._trusted_root = trusted_root
        self._daemon_version = current_daemon_version
        self._expected_tenant_id = expected_tenant_id
        self._expected_environment = expected_environment
        self._provider = provider
        self._state_path = state_path

        self._lock = asyncio.Lock()
        self._current_bundle_version = 0
        self._current_root_version = trusted_root.root_version
        self._current_timestamp_version = 0
        self._active: _ActiveBundleSnapshot | None = None
        self._offline_mode = OfflineMode.ONLINE
        self._offline_reason: str | None = None
        self._last_error: str | None = None
        self._on_activate_callbacks: list[Callable[[VerifiedBundle], Any]] = []
        self._on_mode_change_callbacks: list[Callable[[OfflineMode, str | None], Any]] = []

        self._load_persisted_versions()

    @property
    def has_provider(self) -> bool:
        return self._provider is not None

    def register_on_activate(self, callback: Callable[[VerifiedBundle], Any]) -> None:
        """Register a synchronous hook called whenever a verified bundle is activated."""
        self._on_activate_callbacks.append(callback)

    def register_on_mode_change(self, callback: Callable[[OfflineMode, str | None], Any]) -> None:
        """Register a synchronous hook called whenever offline_mode transitions."""
        self._on_mode_change_callbacks.append(callback)

    def _set_offline_mode(self, mode: OfflineMode, reason: str | None) -> None:
        prev_mode = self._offline_mode
        self._offline_mode = mode
        self._offline_reason = reason
        if prev_mode != mode:
            for cb in list(self._on_mode_change_callbacks):
                try:
                    cb(mode, reason)
                except Exception as exc:
                    logger.warning("BundleManager on_mode_change callback failed: %s", exc)

    def _load_persisted_versions(self) -> None:
        if self._state_path is None or not self._state_path.is_file():
            return
        try:
            raw = json.loads(self._state_path.read_text(encoding="utf-8"))
            self._current_bundle_version = max(0, int(raw.get("bundle_version", 0)))
            self._current_root_version = max(
                self._trusted_root.root_version,
                int(raw.get("root_version", self._trusted_root.root_version)),
            )
            self._current_timestamp_version = max(0, int(raw.get("timestamp_version", 0)))
        except (OSError, ValueError, TypeError) as exc:
            logger.warning("Failed to load persisted bundle version floor: %s", exc)

    def _persist_versions(self) -> None:
        if self._state_path is None:
            return
        self._state_path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "bundle_version": self._current_bundle_version,
            "root_version": self._current_root_version,
            "timestamp_version": self._current_timestamp_version,
        }
        tmp = self._state_path.with_suffix(".tmp")
        tmp.write_text(json.dumps(payload, sort_keys=True), encoding="utf-8")
        os.chmod(tmp, stat.S_IRUSR | stat.S_IWUSR)
        tmp.replace(self._state_path)

    @property
    def offline_mode(self) -> OfflineMode:
        return self._offline_mode

    @property
    def offline_reason(self) -> str | None:
        return self._offline_reason

    @property
    def current_bundle_version(self) -> int:
        return self._current_bundle_version

    @property
    def current_root_version(self) -> int:
        return self._current_root_version

    @property
    def active_bundle(self) -> VerifiedBundle | None:
        return self._active.verified if self._active is not None else None

    @property
    def last_error(self) -> str | None:
        return self._last_error

    def verify_and_activate(
        self,
        payload: ControlPlaneBundlePayload,
        *,
        now: datetime | None = None,
    ) -> VerifiedBundle:
        """Synchronously verify TUF-Lite bundle, parse skills/configs, and swap atomically."""
        ref_now = _ensure_utc(now or datetime.now(UTC))
        try:
            verified = verify_tuf_lite_bundle(
                payload,
                self._trusted_root,
                current_daemon_version=self._daemon_version,
                expected_tenant_id=self._expected_tenant_id,
                expected_environment=self._expected_environment,
                current_verified_bundle_version=self._current_bundle_version,
                current_verified_root_version=self._current_root_version,
                current_verified_timestamp_version=self._current_timestamp_version,
                now=ref_now,
            )
            skills, configs, texts = _parse_bundle_contents(verified)
        except BundleExpiredError as exc:
            self._last_error = str(exc)
            self._set_offline_mode(OfflineMode.READ_ONLY_OFFLINE, str(exc))
            raise
        except BundleVerificationError as exc:
            self._last_error = str(exc)
            raise

        # Atomic reference swap only after full verification & parsing succeed.
        self._active = _ActiveBundleSnapshot(
            verified=verified,
            skills=skills,
            configs=configs,
            texts=texts,
            activated_at=ref_now,
        )
        self._trusted_root = verified.root
        self._current_bundle_version = verified.manifest.bundle_version
        self._current_root_version = verified.root.root_version
        self._current_timestamp_version = verified.timestamp.timestamp_version
        self._last_error = None
        self._set_offline_mode(OfflineMode.ONLINE, None)
        self._persist_versions()
        for cb in list(self._on_activate_callbacks):
            try:
                cb(verified)
            except Exception as exc:
                logger.warning("BundleManager on_activate callback failed: %s", exc)
        return verified

    async def refresh_from_provider(
        self,
        *,
        now: datetime | None = None,
        raise_on_error: bool = False,
    ) -> VerifiedBundle | None:
        """Fetch latest bundle from provider, degrading to read_only_offline if lease expired."""
        if self._provider is None:
            self.check_offline_lease(now=now)
            return self.active_bundle

        async with self._lock:
            try:
                payload = await self._provider.fetch_bundle(
                    current_bundle_version=self._current_bundle_version,
                    current_root_version=self._current_root_version,
                )
            except (httpx.HTTPError, OSError, TimeoutError, ConnectionError) as exc:
                self._last_error = f"Control plane unreachable: {exc}"
                if self._active is None:
                    self._set_offline_mode(
                        OfflineMode.READ_ONLY_OFFLINE,
                        f"Control plane unreachable with no active bundle: {exc}",
                    )
                else:
                    self.check_offline_lease(now=now)
                if raise_on_error:
                    raise
                return None

            try:
                return self.verify_and_activate(payload, now=now)
            except BundleVerificationError:
                self.check_offline_lease(now=now)
                if raise_on_error:
                    raise
                return None

    def check_offline_lease(self, *, now: datetime | None = None) -> OfflineMode:
        """Degrade to read_only_offline if active bundle is missing or past expires_at."""
        ref_now = _ensure_utc(now or datetime.now(UTC))
        if self._active is None:
            if self._provider is not None or self._offline_mode == OfflineMode.READ_ONLY_OFFLINE:
                self._set_offline_mode(
                    OfflineMode.READ_ONLY_OFFLINE,
                    self._offline_reason or "no verified control-plane bundle activated",
                )
            return self._offline_mode

        root_exp = _ensure_utc(self._active.verified.root.expires_at)
        ts_exp = _ensure_utc(self._active.verified.timestamp.expires_at)
        manifest_exp = _ensure_utc(self._active.verified.manifest.expires_at)
        if ref_now >= root_exp:
            self._set_offline_mode(
                OfflineMode.READ_ONLY_OFFLINE,
                f"root.json expired at {root_exp.isoformat()}",
            )
        elif ref_now >= ts_exp:
            self._set_offline_mode(
                OfflineMode.READ_ONLY_OFFLINE,
                f"timestamp.json expired at {ts_exp.isoformat()}",
            )
        elif ref_now >= manifest_exp:
            self._set_offline_mode(
                OfflineMode.READ_ONLY_OFFLINE,
                f"manifest.json expired at {manifest_exp.isoformat()}",
            )
        return self._offline_mode

    def assert_online_for_action(self, operation: str, *, now: datetime | None = None) -> None:
        """Block LLM tool calls, mutations, and escalations while in read_only_offline mode."""
        mode = self.check_offline_lease(now=now)
        if self._active is None:
            raise OfflineReadOnlyError(
                f"Operation {operation!r} blocked: no verified control-plane bundle activated"
            )
        if mode == OfflineMode.READ_ONLY_OFFLINE:
            reason = self._offline_reason or "control-plane offline grace lease expired"
            raise OfflineReadOnlyError(
                f"Operation {operation!r} blocked in read_only_offline mode: {reason}"
            )

    def get_skills(self) -> dict[str, ParsedSkill]:
        if self._active is None:
            return {}
        return dict(self._active.skills)

    def get_policy(self) -> dict[str, Any]:
        return self.get_config("policy.yaml")

    def get_config(self, relpath: str) -> dict[str, Any]:
        if self._active is None:
            return {}
        cfg = self._active.configs.get(relpath)
        return copy.deepcopy(cfg) if isinstance(cfg, dict) else {}

    def get_text(self, relpath: str) -> str | None:
        if self._active is None:
            return None
        return self._active.texts.get(relpath)

    def get_allowed_link_origins(self) -> list[str]:
        a2ui_cfg = self.get_policy().get("a2ui")
        if isinstance(a2ui_cfg, dict):
            origins = a2ui_cfg.get("allowed_link_origins")
            if isinstance(origins, list):
                return [str(o) for o in origins if isinstance(o, str)]
        return ["http://127.0.0.1"]

    def get_status_summary(self) -> dict[str, Any]:
        self.check_offline_lease()
        ts_exp = (
            _ensure_utc(self._active.verified.timestamp.expires_at).isoformat()
            if self._active is not None
            else None
        )
        return {
            "bundle_version": self._current_bundle_version or None,
            "root_version": self._current_root_version,
            "timestamp_version": self._current_timestamp_version or None,
            "expires_at": ts_exp,
            "offline_mode": self._offline_mode.value,
            "read_only_offline": self._offline_mode == OfflineMode.READ_ONLY_OFFLINE,
            "offline_reason": self._offline_reason,
            "last_error": self._last_error,
            "skill_count": len(self._active.skills) if self._active is not None else 0,
        }
