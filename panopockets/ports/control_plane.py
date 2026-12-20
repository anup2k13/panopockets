"""Port 1: ControlPlaneProvider (TUF-Lite signed bundle fetch)."""

from __future__ import annotations

from typing import Any, Protocol, runtime_checkable

from panopockets.common.models import ControlPlaneBundlePayload, SignedEnvelope


@runtime_checkable
class ControlPlaneProvider(Protocol):
    """Fetches TUF-Lite signed control-plane bundles and root rotation metadata."""

    async def fetch_bundle(
        self,
        *,
        current_bundle_version: int = 0,
        current_root_version: int = 0,
    ) -> ControlPlaneBundlePayload:
        """Download root, manifest, timestamp envelopes and all bundle files."""
        ...

    async def fetch_root(self, *, from_version: int) -> SignedEnvelope | None:
        """Fetch an updated root.json envelope if newer than from_version."""
        ...

    def get_endpoint_info(self) -> dict[str, Any]:
        """Return non-secret endpoint metadata for diagnostics/audit."""
        ...
