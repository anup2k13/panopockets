"""Port 2: IdentityProvider (corporate principal & 4-domain binding)."""

from __future__ import annotations

from typing import Protocol, runtime_checkable

from panopockets.common.models import AuthBindingStatus, AuthDomain, Principal


@runtime_checkable
class IdentityProvider(Protocol):
    """Authenticates the authoritative corporate principal and checks bound domains."""

    async def get_current_principal(self) -> Principal | None:
        """Return the currently authenticated principal, or None if signed out."""
        ...

    async def authenticate(self, *, persona_hint: str | None = None) -> Principal:
        """Perform sign-in and return the bound Principal with opaque_id."""
        ...

    async def verify_bound_identities(
        self,
        principal: Principal,
    ) -> dict[AuthDomain, AuthBindingStatus]:
        """Verify all 4 bound auth domains against the corporate principal."""
        ...

    async def sign_out(self, principal_id: str) -> None:
        """Invalidate identity session state for principal_id."""
        ...
