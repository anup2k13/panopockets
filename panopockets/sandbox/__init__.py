"""Executable contract and failure-simulation sandbox for PanoPockets (100% synthetic data)."""

from panopockets.sandbox.mock_automation_auth import (
    MockAutomationAuthBroker,
    SandboxAutomationAuthProvider,
    SandboxIdentityProvider,
    create_automation_auth_app,
)
from panopockets.sandbox.mock_deepagent_server import (
    MockDeepAgentStore,
    create_deepagent_app,
)
from panopockets.sandbox.mock_workfront_api import (
    MockWorkfrontStore,
    create_workfront_app,
)
from panopockets.sandbox.synthetic_data import (
    DEFAULT_INSTALL_SALT,
    SYNTH_ISSUER,
    SYNTH_TENANT_ID,
    build_synthetic_principals,
    build_synthetic_workspace_files,
)

__all__ = [
    "DEFAULT_INSTALL_SALT",
    "SYNTH_ISSUER",
    "SYNTH_TENANT_ID",
    "MockAutomationAuthBroker",
    "MockDeepAgentStore",
    "MockWorkfrontStore",
    "SandboxAutomationAuthProvider",
    "SandboxIdentityProvider",
    "build_synthetic_principals",
    "build_synthetic_workspace_files",
    "create_automation_auth_app",
    "create_deepagent_app",
    "create_workfront_app",
]
