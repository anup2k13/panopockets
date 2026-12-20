"""Port 3: AutomationAuthProvider (delegated short-lived user tokens)."""

from __future__ import annotations

from typing import Protocol, runtime_checkable

from panopockets.common.models import DelegatedToken, Principal


@runtime_checkable
class AutomationAuthProvider(Protocol):
    """Mints short-lived, per-user, audience- and scope-restricted delegated tokens."""

    async def mint_delegated_token(
        self,
        principal: Principal,
        *,
        audience: str,
        scopes: tuple[str, ...],
    ) -> DelegatedToken:
        """Request a delegated token strictly bound to principal, audience, and scopes."""
        ...

    async def revoke_principal_tokens(self, principal_id: str) -> None:
        """Revoke all active delegated tokens cached or issued for principal_id."""
        ...

    async def validate_token(
        self,
        token: str,
        *,
        required_scopes: tuple[str, ...] = (),
    ) -> bool:
        """Verify token validity, expiry, revocation status, and required scopes."""
        ...
