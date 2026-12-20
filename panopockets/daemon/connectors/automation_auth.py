"""HttpAutomationAuthProvider implementing delegated short-lived user token acquisition."""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime, timedelta
from urllib.parse import urlparse

import httpx

from panopockets.common.models import DelegatedToken, Principal
from panopockets.common.tls import inject_corporate_tls


class HttpAutomationAuthProvider:
    """AutomationAuthProvider port client backed by corporate TLS & short-lived cache.

    Never stores long-lived service keys; caches delegated tokens strictly in RAM
    keyed by `(principal_opaque_id, audience, sorted_scopes)` and evicts immediately
    on 401/403, revocation, or sign-out.
    """

    def __init__(
        self,
        *,
        token_endpoint: str,
        revoke_endpoint: str | None = None,
        introspect_endpoint: str | None = None,
        refresh_skew_seconds: int = 60,
        default_ttl_seconds: int = 900,
        allowed_hosts: tuple[str, ...] = (),
        transport: httpx.AsyncBaseTransport | None = None,
        timeout_seconds: float = 10.0,
    ) -> None:
        inject_corporate_tls()
        self._token_endpoint = token_endpoint
        self._revoke_endpoint = revoke_endpoint
        self._introspect_endpoint = introspect_endpoint
        self._refresh_skew = timedelta(seconds=max(0, refresh_skew_seconds))
        self._default_ttl_seconds = default_ttl_seconds
        self._allowed_hosts = {h.lower() for h in allowed_hosts}
        self._validate_url(self._token_endpoint)
        if self._revoke_endpoint:
            self._validate_url(self._revoke_endpoint)
        if self._introspect_endpoint:
            self._validate_url(self._introspect_endpoint)

        self._client = httpx.AsyncClient(
            transport=transport,
            timeout=timeout_seconds,
            trust_env=True,
        )
        self._lock = asyncio.Lock()
        self._cache: dict[tuple[str, str, tuple[str, ...]], DelegatedToken] = {}

    def _validate_url(self, url: str) -> None:
        parsed = urlparse(url)
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            raise ValueError(f"Invalid Automation Auth endpoint URL: {url!r}")
        if self._allowed_hosts and parsed.hostname.lower() not in self._allowed_hosts:
            raise PermissionError(
                f"Automation Auth host {parsed.hostname!r} not in signed allowlist"
            )

    def _cache_key(
        self,
        principal_id: str,
        audience: str,
        scopes: tuple[str, ...],
    ) -> tuple[str, str, tuple[str, ...]]:
        return (principal_id, audience, tuple(sorted(set(scopes))))

    def _is_usable(self, token: DelegatedToken, now: datetime) -> bool:
        exp = token.expires_at if token.expires_at.tzinfo else token.expires_at.replace(tzinfo=UTC)
        return (now + self._refresh_skew) < exp

    async def mint_delegated_token(
        self,
        principal: Principal,
        *,
        audience: str,
        scopes: tuple[str, ...],
    ) -> DelegatedToken:
        key = self._cache_key(principal.opaque_id, audience, scopes)
        now = datetime.now(UTC)
        async with self._lock:
            cached = self._cache.get(key)
            if cached is not None and self._is_usable(cached, now):
                return cached

        resp = await self._client.post(
            self._token_endpoint,
            json={
                "principal": principal.model_dump(mode="json"),
                "audience": audience,
                "scopes": list(scopes),
                "ttl_seconds": self._default_ttl_seconds,
            },
        )
        if resp.status_code in (401, 403):
            await self.evict_principal(principal.opaque_id)
            raise PermissionError(
                f"Automation Auth denied delegated token (HTTP {resp.status_code})"
            )
        resp.raise_for_status()
        token = DelegatedToken.model_validate(resp.json())
        if token.principal_opaque_id != principal.opaque_id:
            await self.evict_principal(principal.opaque_id)
            raise PermissionError("Automation Auth returned token for mismatched principal")

        async with self._lock:
            self._cache[key] = token
        return token

    async def evict_principal(self, principal_id: str) -> int:
        """Remove all cached tokens for principal_id from RAM."""
        async with self._lock:
            to_remove = [k for k in self._cache if k[0] == principal_id]
            for k in to_remove:
                self._cache.pop(k, None)
            return len(to_remove)

    async def revoke_principal_tokens(self, principal_id: str) -> None:
        await self.evict_principal(principal_id)
        if self._revoke_endpoint:
            resp = await self._client.post(
                self._revoke_endpoint,
                json={"principal_id": principal_id},
            )
            resp.raise_for_status()

    async def validate_token(
        self,
        token: str,
        *,
        required_scopes: tuple[str, ...] = (),
    ) -> bool:
        if not token:
            return False
        if self._introspect_endpoint:
            resp = await self._client.post(
                self._introspect_endpoint,
                json={
                    "token": token,
                    "required_scopes": list(required_scopes),
                },
            )
            if resp.status_code != 200:
                return False
            data = resp.json()
            return bool(data.get("active", False))

        # Local cache fallback when no introspect endpoint is configured.
        now = datetime.now(UTC)
        req_scopes = set(required_scopes)
        async with self._lock:
            for cached in self._cache.values():
                if cached.access_token == token:
                    return (not cached.is_expired(now)) and req_scopes.issubset(cached.scopes)
        return False

    async def close(self) -> None:
        async with self._lock:
            self._cache.clear()
        await self._client.aclose()
