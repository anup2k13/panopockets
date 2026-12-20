"""Strict YAML-frontmatter capability manifest + Markdown body parser for skills/*.md."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import yaml
from pydantic import ValidationError

from panopockets.common.crypto import sha256_hex
from panopockets.common.models import ParsedSkill, SkillManifest

MAX_SKILL_FILE_BYTES = 256 * 1024  # 256 KiB ceiling guards against YAML bombs.
_HOST_RE = re.compile(
    r"^(?!-)[A-Za-z0-9-]{1,63}(?<!-)(?:\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))*$"
)
_FIELD_RE = re.compile(r"^[A-Za-z0-9_:\.\-]+$")
_SCOPE_RE = re.compile(r"^[A-Za-z0-9_:\.\-/]+$")


class SkillParseError(ValueError):
    """Raised when a declarative skill file violates the strict capability contract."""


class _UniqueKeySafeLoader(yaml.SafeLoader):
    """YAML SafeLoader that rejects duplicate mapping keys to prevent parser confusion."""


def _construct_unique_mapping(
    loader: _UniqueKeySafeLoader,
    node: yaml.nodes.MappingNode,
    deep: bool = False,
) -> dict[Any, Any]:
    mapping: dict[Any, Any] = {}
    for key_node, value_node in node.value:
        key = loader.construct_object(key_node, deep=deep)
        if not isinstance(key, str):
            raise SkillParseError(f"YAML frontmatter keys must be strings; got {type(key).__name__}")
        if key in mapping:
            raise SkillParseError(f"Duplicate YAML frontmatter key detected: {key!r}")
        mapping[key] = loader.construct_object(value_node, deep=deep)
    return mapping


_UniqueKeySafeLoader.add_constructor(
    yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG,
    _construct_unique_mapping,
)


def _split_frontmatter(raw_text: str) -> tuple[str, str]:
    normalized = raw_text.replace("\r\n", "\n")
    if not normalized.startswith("---\n"):
        raise SkillParseError("Skill file must begin with YAML frontmatter delimiter '---'")
    rest = normalized[4:]
    # Find the FIRST closing '---' delimiter on its own line.
    # Everything after this line is treated strictly as opaque narrative Markdown.
    match = re.search(r"^---[ \t]*(?:\n|\Z)", rest, flags=re.MULTILINE)
    if match is None:
        raise SkillParseError("Skill file missing closing YAML frontmatter delimiter '---'")
    frontmatter = rest[: match.start()]
    body = rest[match.end() :]
    if not frontmatter.strip():
        raise SkillParseError("Skill YAML frontmatter cannot be empty")
    return frontmatter, body


def _validate_host(host: str) -> None:
    if not host or host != host.strip():
        raise SkillParseError(f"Invalid allowed_hosts entry: {host!r}")
    if "*" in host or "://" in host or "/" in host or "@" in host or " " in host:
        raise SkillParseError(
            f"allowed_hosts must contain exact hostnames without wildcards/schemes/paths: {host!r}"
        )
    if host.lower() == "localhost":
        return
    if not _HOST_RE.match(host):
        raise SkillParseError(f"Malformed hostname in allowed_hosts: {host!r}")


def _validate_endpoint(endpoint: str) -> None:
    if not endpoint.startswith("/"):
        raise SkillParseError(f"Skill endpoint must start with '/': {endpoint!r}")
    if ".." in endpoint or "://" in endpoint or "?" in endpoint or "#" in endpoint:
        raise SkillParseError(f"Skill endpoint contains forbidden syntax: {endpoint!r}")
    if any(ch.isspace() for ch in endpoint) or "\\" in endpoint:
        raise SkillParseError(f"Skill endpoint contains whitespace or backslash: {endpoint!r}")


def _validate_field_list(values: tuple[str, ...], *, label: str, require_de_prefix: bool = False) -> None:
    seen: set[str] = set()
    for item in values:
        if not _FIELD_RE.match(item):
            raise SkillParseError(f"Invalid identifier in {label}: {item!r}")
        if require_de_prefix and not item.startswith("DE:"):
            raise SkillParseError(f"custom_de_fields entry must start with 'DE:': {item!r}")
        if item in seen:
            raise SkillParseError(f"Duplicate entry in {label}: {item!r}")
        seen.add(item)


def _validate_manifest_semantics(manifest: SkillManifest) -> None:
    _validate_endpoint(manifest.endpoint)
    for host in manifest.allowed_hosts:
        _validate_host(host)
    _validate_field_list(manifest.fields, label="fields")
    _validate_field_list(manifest.custom_de_fields, label="custom_de_fields", require_de_prefix=True)
    _validate_field_list(manifest.projected_hash_fields, label="projected_hash_fields")
    _validate_field_list(manifest.tainted_fields, label="tainted_fields")
    for dep in manifest.dependencies:
        if dep == manifest.dataset_id:
            raise SkillParseError(f"Skill {manifest.dataset_id!r} cannot depend on itself")
        if not re.match(r"^[a-z][a-z0-9_\-]{1,63}$", dep):
            raise SkillParseError(f"Invalid dependency dataset_id: {dep!r}")
    for scope in manifest.required_scopes:
        if not _SCOPE_RE.match(scope):
            raise SkillParseError(f"Invalid scope string: {scope!r}")


def parse_skill_text(
    text: str,
    *,
    source_path: str | None = None,
) -> ParsedSkill:
    """Parse a declarative skill markdown file strictly.

    Security invariant (PLAN.md Section 7.4):
    Only the YAML frontmatter is parsed into SkillManifest. The Markdown body
    is opaque reasoning guidance and can NEVER grant hosts, scopes, or permissions.
    """
    raw_bytes = text.encode("utf-8")
    if len(raw_bytes) > MAX_SKILL_FILE_BYTES:
        raise SkillParseError(
            f"Skill file exceeds maximum size of {MAX_SKILL_FILE_BYTES} bytes"
        )

    frontmatter_str, markdown_body = _split_frontmatter(text)
    try:
        loaded = yaml.load(frontmatter_str, Loader=_UniqueKeySafeLoader)
    except yaml.YAMLError as exc:
        raise SkillParseError(f"Invalid YAML frontmatter: {exc}") from exc

    if not isinstance(loaded, dict):
        raise SkillParseError("YAML frontmatter must deserialize to a mapping object")

    try:
        manifest = SkillManifest.model_validate(loaded)
    except ValidationError as exc:
        raise SkillParseError(f"Skill capability manifest validation failed: {exc}") from exc

    _validate_manifest_semantics(manifest)

    return ParsedSkill(
        manifest=manifest,
        markdown_body=markdown_body,
        source_path=source_path,
        raw_sha256=sha256_hex(raw_bytes),
    )


def parse_skill_file(path: Path) -> ParsedSkill:
    """Read and strictly parse a skill markdown file from disk."""
    raw = path.read_bytes()
    if len(raw) > MAX_SKILL_FILE_BYTES:
        raise SkillParseError(
            f"Skill file {path} exceeds maximum size of {MAX_SKILL_FILE_BYTES} bytes"
        )
    return parse_skill_text(raw.decode("utf-8"), source_path=str(path))
