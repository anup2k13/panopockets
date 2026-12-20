"""Mock Corporate Automation Authorization broker (short-lived scoped JWTs + chaos)."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, ConfigDict, Field

from panopockets.common.models import (
    AuthBindingStatus,
    AuthDomain,
    DelegatedToken,
    Principal,
)
from panopockets.sandbox.synthetic_data import (
    DEFAULT_INSTALL_SALT,
    PERSONA_ALEX,
    SYNTH_ISSUER,
    build_synthetic_principals,
    resolve_synthetic_persona_key,
)


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(segment: str) -> bytes:
    padding = "=" * (-len(segment) % 4)
    return base64.urlsafe_b64decode((segment + padding).encode("ascii"))


@dataclass
class _IssuedTokenRecord:
    jti: str
    principal_opaque_id: str
    persona_key: str | None
    audience: str
    scopes: tuple[str, ...]
    issued_at: datetime
    expires_at: datetime
    revoked: bool = False


class MockAutomationAuthBroker:
    """In-memory delegated token broker issuing HMAC-SHA256 compact JWTs."""

    def __init__(
        self,
        *,
        install_salt: bytes = DEFAULT_INSTALL_SALT,
        signing_secret: bytes | None = None,
        default_ttl_seconds: int = 900,
    ) -> None:
        self.install_salt = install_salt
        self._signing_secret = signing_secret or secrets.token_bytes(32)
        self.default_ttl_seconds = default_ttl_seconds
        self.principals: dict[str, Principal] = build_synthetic_principals(install_salt=install_salt)
        self._opaque_to_persona: dict[str, str] = {
            p.opaque_id: key for key, p in self.principals.items()
        }
        self._identity_to_persona: dict[tuple[str, str, str], str] = {
            (p.issuer, p.tenant_id, p.subject_oid): key for key, p in self.principals.items()
        }
        self._tokens: dict[str, _IssuedTokenRecord] = {}
        self.revoked_principals: set[str] = set()
        self.force_403_global: bool = False
        self.force_403_principals: set[str] = set()
        self.force_expired_next: int = 0
        self.force_expired_all: bool = False

    def resolve_persona_for_principal(self, principal_opaque_id: str) -> str | None:
        return self._opaque_to_persona.get(principal_opaque_id)

    def resolve_persona_for_identity(
        self,
        *,
        issuer: str = "",
        tenant_id: str = "",
        subject_oid: str = "",
        opaque_id: str = "",
        email: str = "",
    ) -> str | None:
        """Resolve synthetic persona by local opaque_id or authoritative (iss, tid, sub)."""
        if opaque_id:
            found = self._opaque_to_persona.get(opaque_id)
            if found is not None:
                return found
        if issuer and tenant_id and subject_oid:
            found = self._identity_to_persona.get((issuer, tenant_id, subject_oid))
            if found is not None:
                if opaque_id:
                    self._opaque_to_persona[opaque_id] = found
                return found
        found = resolve_synthetic_persona_key(
            issuer=issuer,
            tenant_id=tenant_id,
            subject_oid=subject_oid,
            email=email,
        )
        if found is not None and opaque_id:
            self._opaque_to_persona[opaque_id] = found
        return found

    def _sign_jwt(self, payload: dict[str, Any]) -> str:
        header = {"alg": "HS256", "typ": "JWT"}
        h_b64 = _b64url_encode(json.dumps(header, sort_keys=True, separators=(",", ":")).encode())
        p_b64 = _b64url_encode(json.dumps(payload, sort_keys=True, separators=(",", ":")).encode())
        signing_input = f"{h_b64}.{p_b64}".encode("ascii")
        sig = hmac.new(self._signing_secret, signing_input, hashlib.sha256).digest()
        return f"{h_b64}.{p_b64}.{_b64url_encode(sig)}"

    def decode_and_verify_jwt(
        self,
        token: str,
        *,
        required_scopes: tuple[str, ...] = (),
        expected_audience: str | None = None,
        now: datetime | None = None,
    ) -> dict[str, Any] | None:
        ref = now or datetime.now(UTC)
        parts = token.split(".")
        if len(parts) != 3:
            return None
        h_b64, p_b64, s_b64 = parts
        signing_input = f"{h_b64}.{p_b64}".encode("ascii")
        expected_sig = hmac.new(self._signing_secret, signing_input, hashlib.sha256).digest()
        try:
            actual_sig = _b64url_decode(s_b64)
            payload = json.loads(_b64url_decode(p_b64).decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            return None
        if not hmac.compare_digest(actual_sig, expected_sig):
            return None

        jti = str(payload.get("jti", ""))
        rec = self._tokens.get(jti)
        if rec is None or rec.revoked:
            return None
        principal_id = str(payload.get("pp_oid", ""))
        if principal_id in self.revoked_principals:
            return None
        if self.force_403_global or principal_id in self.force_403_principals:
            return None
        exp = int(payload.get("exp", 0))
        if int(ref.timestamp()) >= exp:
            return None
        if expected_audience and payload.get("aud") != expected_audience:
            return None
        token_scopes = set(str(payload.get("scp", "")).split()) if payload.get("scp") else set()
        if required_scopes and not set(required_scopes).issubset(token_scopes):
            return None
        return payload

    def mint_token(
        self,
        principal: Principal,
        *,
        audience: str,
        scopes: tuple[str, ...],
        ttl_seconds: int | None = None,
        now: datetime | None = None,
    ) -> DelegatedToken:
        if self.force_403_global or principal.opaque_id in self.force_403_principals:
            raise PermissionError("Automation Auth forced 403 for principal")
        if principal.opaque_id in self.revoked_principals:
            raise PermissionError("Principal tokens are revoked")

        ref = now or datetime.now(UTC)
        jti = f"jti-{secrets.token_hex(8)}"
        if self.force_expired_all or self.force_expired_next > 0:
            if self.force_expired_next > 0:
                self.force_expired_next -= 1
            issued_at = ref - timedelta(minutes=30)
            expires_at = ref - timedelta(seconds=1)
        else:
            issued_at = ref
            expires_at = ref + timedelta(seconds=ttl_seconds or self.default_ttl_seconds)

        persona_key = self.resolve_persona_for_identity(
            issuer=principal.issuer,
            tenant_id=principal.tenant_id,
            subject_oid=principal.subject_oid,
            opaque_id=principal.opaque_id,
            email=principal.email,
        )
        payload: dict[str, Any] = {
            "iss": SYNTH_ISSUER,
            "tid": principal.tenant_id,
            "sub": principal.subject_oid,
            "pp_oid": principal.opaque_id,
            "email": principal.email,
            "persona": persona_key or "",
            "aud": audience,
            "scp": " ".join(scopes),
            "jti": jti,
            "iat": int(issued_at.timestamp()),
            "exp": int(expires_at.timestamp()),
        }
        jwt_str = self._sign_jwt(payload)
        self._tokens[jti] = _IssuedTokenRecord(
            jti=jti,
            principal_opaque_id=principal.opaque_id,
            persona_key=persona_key,
            audience=audience,
            scopes=tuple(scopes),
            issued_at=issued_at,
            expires_at=expires_at,
        )
        return DelegatedToken(
            access_token=jwt_str,
            audience=audience,
            scopes=tuple(scopes),
            principal_opaque_id=principal.opaque_id,
            issued_at=issued_at,
            expires_at=expires_at,
            jti=jti,
        )

    def revoke_principal(self, principal_id: str, *, block_future: bool = False) -> int:
        """Revoke all existing tokens for principal_id.

        Normal session logout (`block_future=False`) invalidates all active tokens
        immediately while still allowing the user to sign back in later.
        Chaos revocation (`block_future=True`) additionally blocks future token minting
        until chaos state is reset.
        """
        if block_future:
            self.revoked_principals.add(principal_id)
        count = 0
        for rec in self._tokens.values():
            if rec.principal_opaque_id == principal_id and not rec.revoked:
                rec.revoked = True
                count += 1
        return count

    def revoke_token_str(self, token: str) -> bool:
        parts = token.split(".")
        if len(parts) != 3:
            return False
        try:
            payload = json.loads(_b64url_decode(parts[1]).decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            return False
        jti = str(payload.get("jti", ""))
        rec = self._tokens.get(jti)
        if rec is None:
            return False
        rec.revoked = True
        return True

    def expire_all(self) -> int:
        self.force_expired_all = True
        past = datetime.now(UTC) - timedelta(seconds=1)
        count = 0
        for rec in self._tokens.values():
            rec.expires_at = past
            rec.revoked = True
            count += 1
        return count

    def reset_chaos(self) -> None:
        self.revoked_principals.clear()
        self.force_403_global = False
        self.force_403_principals.clear()
        self.force_expired_next = 0
        self.force_expired_all = False

    def chaos_state(self) -> dict[str, Any]:
        return {
            "revoked_principals": sorted(self.revoked_principals),
            "force_403_global": self.force_403_global,
            "force_403_principals": sorted(self.force_403_principals),
            "force_expired_next": self.force_expired_next,
            "force_expired_all": self.force_expired_all,
            "issued_token_count": len(self._tokens),
        }


# ---------------------------------------------------------------------------
# FastAPI App
# ---------------------------------------------------------------------------


class _TokenRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    persona: str | None = None
    principal: Principal | None = None
    audience: str = "workfront-api"
    scopes: list[str] = Field(default_factory=list)
    ttl_seconds: int | None = Field(default=None, ge=1, le=3600)


class _RevokeRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    principal_id: str | None = None
    token: str | None = None


class _IntrospectRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    token: str = Field(min_length=1)
    required_scopes: list[str] = Field(default_factory=list)
    expected_audience: str | None = None


class _ChaosExpireRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    mode: str = "all"  # "all" | "next"
    count: int = Field(default=1, ge=1, le=100)


class _ChaosForce403Request(BaseModel):
    model_config = ConfigDict(extra="forbid")
    enabled: bool = True
    principal_id: str | None = None


def create_automation_auth_app(
    broker: MockAutomationAuthBroker | None = None,
) -> FastAPI:
    """Create the mock Automation Authorization FastAPI server."""
    active_broker = broker or MockAutomationAuthBroker()
    app = FastAPI(title="PanoPockets Mock Automation Auth", version="0.1.0")
    app.state.broker = active_broker

    @app.get("/health")
    async def health() -> dict[str, Any]:
        return {
            "status": "ok",
            "issuer": SYNTH_ISSUER,
            "personas": sorted(active_broker.principals.keys()),
        }

    @app.post("/oauth/token")
    async def issue_token(req: _TokenRequest) -> dict[str, Any]:
        if req.principal is not None:
            principal = req.principal
        else:
            persona_key = req.persona or PERSONA_ALEX
            if persona_key not in active_broker.principals:
                raise HTTPException(status_code=404, detail=f"Unknown persona {persona_key!r}")
            principal = active_broker.principals[persona_key]
        try:
            tok = active_broker.mint_token(
                principal,
                audience=req.audience,
                scopes=tuple(req.scopes),
                ttl_seconds=req.ttl_seconds,
            )
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        return tok.model_dump(mode="json")

    @app.post("/oauth/revoke")
    async def revoke(req: _RevokeRequest) -> dict[str, Any]:
        revoked_count = 0
        if req.principal_id:
            revoked_count += active_broker.revoke_principal(req.principal_id, block_future=False)
        if req.token and active_broker.revoke_token_str(req.token):
            revoked_count += 1
        return {"status": "revoked", "revoked_count": revoked_count}

    @app.post("/oauth/introspect")
    async def introspect(req: _IntrospectRequest) -> dict[str, Any]:
        claims = active_broker.decode_and_verify_jwt(
            req.token,
            required_scopes=tuple(req.required_scopes),
            expected_audience=req.expected_audience,
        )
        if claims is None:
            return {"active": False}
        return {"active": True, "claims": claims}

    @app.post("/_chaos/expire")
    async def chaos_expire(req: _ChaosExpireRequest) -> dict[str, Any]:
        if req.mode == "next":
            active_broker.force_expired_next = req.count
            return {"status": "chaos_applied", "mode": "next", "count": req.count}
        count = active_broker.expire_all()
        return {"status": "chaos_applied", "mode": "all", "expired_count": count}

    @app.post("/_chaos/revoke")
    async def chaos_revoke(req: _RevokeRequest) -> dict[str, Any]:
        revoked_count = 0
        if req.principal_id:
            revoked_count += active_broker.revoke_principal(req.principal_id, block_future=True)
        if req.token and active_broker.revoke_token_str(req.token):
            revoked_count += 1
        return {"status": "chaos_applied", "revoked_count": revoked_count}

    @app.post("/_chaos/force_403")
    async def chaos_force_403(req: _ChaosForce403Request) -> dict[str, Any]:
        if req.principal_id:
            if req.enabled:
                active_broker.force_403_principals.add(req.principal_id)
            else:
                active_broker.force_403_principals.discard(req.principal_id)
        else:
            active_broker.force_403_global = req.enabled
        return {"status": "chaos_applied", "state": active_broker.chaos_state()}

    @app.post("/_chaos/reset")
    async def chaos_reset() -> dict[str, Any]:
        active_broker.reset_chaos()
        return {"status": "reset", "state": active_broker.chaos_state()}

    @app.get("/_chaos/state")
    async def chaos_state() -> dict[str, Any]:
        return active_broker.chaos_state()

    return app


# ---------------------------------------------------------------------------
# Hexagonal Port Adapters for Sandbox Mode
# ---------------------------------------------------------------------------


class SandboxIdentityProvider:
    """Implements IdentityProvider port over synthetic corporate personas."""

    def __init__(self, *, install_salt: bytes = DEFAULT_INSTALL_SALT) -> None:
        self._principals = build_synthetic_principals(install_salt=install_salt)
        self._current: Principal | None = None

    async def get_current_principal(self) -> Principal | None:
        return self._current

    async def authenticate(self, *, persona_hint: str | None = None) -> Principal:
        key = persona_hint or PERSONA_ALEX
        if key in self._principals:
            self._current = self._principals[key]
            return self._current
        for principal in self._principals.values():
            if principal.email == key or principal.opaque_id == key:
                self._current = principal
                return principal
        raise ValueError(f"Unknown synthetic persona hint: {key!r}")

    async def verify_bound_identities(
        self,
        principal: Principal,
    ) -> dict[AuthDomain, AuthBindingStatus]:
        expires = datetime.now(UTC) + timedelta(hours=8)
        return {
            AuthDomain.AUTOMATION_AUTH: AuthBindingStatus(
                domain=AuthDomain.AUTOMATION_AUTH,
                authenticated=True,
                identity_summary=principal.email,
                tenant_id=principal.tenant_id,
                expires_at=expires,
            ),
            AuthDomain.GITHUB_COPILOT: AuthBindingStatus(
                domain=AuthDomain.GITHUB_COPILOT,
                authenticated=bool(principal.github_login),
                identity_summary=principal.github_login or "",
                tenant_id=principal.github_enterprise_slug,
                expires_at=expires,
            ),
            AuthDomain.ENTRA_WORKIQ: AuthBindingStatus(
                domain=AuthDomain.ENTRA_WORKIQ,
                authenticated=principal.entra_tenant_id == principal.tenant_id,
                identity_summary=principal.entra_oid or "",
                tenant_id=principal.entra_tenant_id,
                expires_at=expires,
            ),
            AuthDomain.MAIN_DEEPAGENT: AuthBindingStatus(
                domain=AuthDomain.MAIN_DEEPAGENT,
                authenticated=True,
                identity_summary="service-own-auth (sandbox)",
                tenant_id=principal.tenant_id,
                expires_at=expires,
            ),
        }

    async def sign_out(self, principal_id: str) -> None:
        if self._current and self._current.opaque_id == principal_id:
            self._current = None


class SandboxAutomationAuthProvider:
    """Implements AutomationAuthProvider port backed by MockAutomationAuthBroker."""

    def __init__(self, broker: MockAutomationAuthBroker | None = None) -> None:
        self.broker = broker or MockAutomationAuthBroker()

    async def mint_delegated_token(
        self,
        principal: Principal,
        *,
        audience: str,
        scopes: tuple[str, ...],
    ) -> DelegatedToken:
        return self.broker.mint_token(principal, audience=audience, scopes=scopes)

    async def revoke_principal_tokens(self, principal_id: str) -> None:
        self.broker.revoke_principal(principal_id, block_future=False)

    async def validate_token(
        self,
        token: str,
        *,
        required_scopes: tuple[str, ...] = (),
    ) -> bool:
        return self.broker.decode_and_verify_jwt(token, required_scopes=required_scopes) is not None
