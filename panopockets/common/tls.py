"""Corporate TLS interception support via OS trust store and subprocess env wiring."""

from __future__ import annotations

import logging
import os
from collections.abc import Mapping
from pathlib import Path

logger = logging.getLogger(__name__)

_TLS_INJECTED = False

_SAFE_PROXY_AND_SYS_VARS: tuple[str, ...] = (
    "PATH",
    "HOME",
    "USER",
    "LOGNAME",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "TMPDIR",
    "TEMP",
    "TMP",
    "SYSTEMROOT",
    "WINDIR",
    "APPDATA",
    "LOCALAPPDATA",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "NO_PROXY",
    "ALL_PROXY",
    "http_proxy",
    "https_proxy",
    "no_proxy",
    "all_proxy",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    "REQUESTS_CA_BUNDLE",
    "NODE_EXTRA_CA_CERTS",
)

_AMBIENT_AUTH_VARS: frozenset[str] = frozenset(
    {
        "GITHUB_TOKEN",
        "GH_TOKEN",
        "GITHUB_PAT",
        "OPENAI_API_KEY",
        "ANTHROPIC_API_KEY",
        "AZURE_OPENAI_API_KEY",
    }
)


def inject_corporate_tls() -> bool:
    """Inject OS trust store into Python ssl via truststore (idempotent)."""
    global _TLS_INJECTED
    if _TLS_INJECTED:
        return True
    try:
        import truststore

        truststore.inject_into_ssl()
        _TLS_INJECTED = True
        logger.debug("Injected OS corporate trust store via truststore")
        return True
    except ImportError:
        logger.warning("truststore is not installed; falling back to default OpenSSL CA bundle")
        return False
    except Exception as exc:  # pragma: no cover - defensive runtime guard
        logger.warning("Failed to inject OS trust store: %s", exc)
        return False


def find_ca_bundle_path(
    explicit_ca_bundle: str | None = None,
    *,
    env: Mapping[str, str] | None = None,
) -> str | None:
    """Resolve the first existing readable CA bundle path for Node/CLI subprocesses."""
    source_env = os.environ if env is None else env
    candidates: list[str | None] = [
        explicit_ca_bundle,
        source_env.get("PANOPOCKETS_CA_BUNDLE"),
        source_env.get("NODE_EXTRA_CA_CERTS"),
        source_env.get("SSL_CERT_FILE"),
        source_env.get("REQUESTS_CA_BUNDLE"),
    ]
    for candidate in candidates:
        if not candidate:
            continue
        path = Path(candidate).expanduser()
        if path.is_file():
            return str(path.resolve())
    return None


def build_subprocess_tls_env(
    base_env: Mapping[str, str] | None = None,
    *,
    extra_ca_certs: str | None = None,
    extra_env: Mapping[str, str] | None = None,
    strip_ambient_auth: bool = True,
) -> dict[str, str]:
    """Build sanitized child subprocess env with CA bundle and corporate proxy propagation.

    By default, strips ambient CLI auth tokens (e.g., GITHUB_TOKEN) so subprocesses
    cannot silently fall back to unauthorized identities (PLAN.md Section 3.3).
    """
    source_env = os.environ if base_env is None else base_env
    child_env: dict[str, str] = {}

    if strip_ambient_auth:
        for key in _SAFE_PROXY_AND_SYS_VARS:
            if key in source_env:
                child_env[key] = source_env[key]
    else:
        child_env.update(source_env)

    ca_bundle = find_ca_bundle_path(extra_ca_certs, env=source_env)
    if ca_bundle:
        child_env["NODE_EXTRA_CA_CERTS"] = ca_bundle
        child_env["SSL_CERT_FILE"] = ca_bundle
        child_env["REQUESTS_CA_BUNDLE"] = ca_bundle

    if extra_env:
        for key, value in extra_env.items():
            if strip_ambient_auth and key in _AMBIENT_AUTH_VARS:
                raise ValueError(f"Refusing to inject ambient auth variable {key!r} into subprocess")
            child_env[key] = value

    return child_env
