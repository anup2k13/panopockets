"""Synthetic stdio MCP server mimicking @microsoft/workiq (using mcp v2 MCPServer).

Advertises both read-only tools (`get_schema`, `fetch`, `ask`) AND blocked write tools
(`create_entity`, `update_entity`, `do_action`) so PanoPockets' Python MCP Policy Proxy
can prove it rejects mutating invocations at the proxy boundary.

Chaos modes are configured via environment variable `WORKIQ_CHAOS_MODE`:
  - `none` (default): normal synthetic M365 responses
  - `error_in_200`: transport-OK response embedding a semantic JSON error payload
  - `reauth_required`: semantic Conditional Access / Entra MFA challenge
  - `oversized_body`: returns >100 KiB payload (`WORKIQ_CHAOS_OVERSIZED_BYTES`)
  - `crash`: exits the MCP subprocess abruptly (code 1) on tool call
"""

from __future__ import annotations

import json
import os
import sys
from typing import Any

from mcp.server.mcpserver import MCPServer

from panopockets.sandbox.synthetic_data import PERSONA_ALEX, build_synthetic_workiq_data

WORKIQ_SCHEMAS: dict[str, dict[str, Any]] = {
    "messages": {
        "entity": "messages",
        "properties": ["id", "subject", "from", "receivedDateTime", "bodyPreview", "classification"],
        "readOnly": True,
    },
    "events": {
        "entity": "events",
        "properties": ["id", "subject", "start", "end", "organizer"],
        "readOnly": True,
    },
    "chats": {
        "entity": "chats",
        "properties": ["id", "topic", "sender", "summary", "sentDateTime"],
        "readOnly": True,
    },
    "driveItems": {
        "entity": "driveItems",
        "properties": ["id", "name", "webUrl", "summary", "lastModifiedDateTime"],
        "readOnly": True,
    },
    "sites": {
        "entity": "sites",
        "properties": ["id", "displayName", "webUrl"],
        "readOnly": True,
    },
    "people": {
        "entity": "people",
        "properties": ["id", "displayName", "mail", "jobTitle"],
        "readOnly": True,
    },
}


def _chaos_mode() -> str:
    return os.environ.get("WORKIQ_CHAOS_MODE", "none").strip().lower()


def _persona() -> str:
    return os.environ.get("WORKIQ_SANDBOX_PERSONA", PERSONA_ALEX).strip() or PERSONA_ALEX


def _maybe_chaos_payload(tool_name: str) -> str | None:
    mode = _chaos_mode()
    if mode == "none" or not mode:
        return None
    if mode == "crash":
        sys.stderr.write(f"[mock_workiq_mcp] Chaos crash triggered on {tool_name}\n")
        sys.stderr.flush()
        os._exit(1)
    if mode == "error_in_200":
        return json.dumps(
            {
                "ok": False,
                "error": {
                    "code": "BadRequest",
                    "message": f"Semantic error embedded in HTTP-200 MCP response ({tool_name})",
                },
            }
        )
    if mode == "reauth_required":
        return json.dumps(
            {
                "ok": False,
                "error": {
                    "code": "AADSTS50076",
                    "message": "Conditional Access requires interactive Entra MFA re-authentication.",
                    "needs_reauth": True,
                },
            }
        )
    if mode == "oversized_body":
        target_bytes = max(32768, int(os.environ.get("WORKIQ_CHAOS_OVERSIZED_BYTES", "131072")))
        filler = "SYNTH_OVERSIZED_M365_DATA_" * ((target_bytes // 25) + 1)
        return json.dumps(
            {
                "ok": True,
                "value": [
                    {
                        "id": "OVERSIZED-001",
                        "subject": "Oversized synthetic thread",
                        "bodyPreview": filler[:target_bytes],
                    }
                ],
            }
        )
    return None


def _parse_collection(odata_path: str) -> str:
    cleaned = odata_path.strip().lstrip("/")
    if "?" in cleaned:
        cleaned = cleaned.split("?", 1)[0]
    first_seg = cleaned.split("/", 1)[0]
    if "(" in first_seg:
        first_seg = first_seg.split("(", 1)[0]
    return first_seg


def build_mock_workiq_server() -> MCPServer:
    """Create the synthetic Work IQ MCPServer instance."""
    mcp = MCPServer("mock-workiq-mcp")
    dataset = build_synthetic_workiq_data()

    @mcp.tool()
    def get_schema(entity: str) -> str:
        """Return allowlisted synthetic M365 schema metadata for an entity collection."""
        chaos = _maybe_chaos_payload("get_schema")
        if chaos is not None:
            return chaos
        schema = WORKIQ_SCHEMAS.get(entity)
        if schema is None:
            return json.dumps(
                {"ok": False, "error": {"code": "UnknownEntity", "message": f"Unknown entity: {entity}"}}
            )
        return json.dumps({"ok": True, "schema": schema})

    @mcp.tool()
    def fetch(odata_path: str, select: str = "", top: int = 10) -> str:
        """Read synthetic M365 items for an OData collection path (read-only)."""
        chaos = _maybe_chaos_payload("fetch")
        if chaos is not None:
            return chaos
        collection = _parse_collection(odata_path)
        items = dataset.get(collection)
        if items is None:
            return json.dumps(
                {
                    "ok": False,
                    "error": {
                        "code": "CollectionNotFound",
                        "message": f"Unsupported OData collection: {collection}",
                    },
                }
            )
        active_persona = _persona()
        scoped = [i for i in items if i.get("persona") == active_persona]
        bounded_top = max(1, min(top, 100))
        sliced = scoped[:bounded_top]
        if select.strip():
            selected_fields = {f.strip() for f in select.split(",") if f.strip()}
            selected_fields.add("id")
            sliced = [{k: v for k, v in row.items() if k in selected_fields} for row in sliced]
        else:
            sliced = [{k: v for k, v in row.items() if k != "persona"} for row in sliced]
        return json.dumps(
            {
                "ok": True,
                "collection": collection,
                "source": "m365_workiq",
                "trusted": False,
                "value": sliced,
            }
        )

    @mcp.tool()
    def ask(question: str) -> str:
        """Synthesize matching synthetic M365 records (includes planted injection email fixture)."""
        chaos = _maybe_chaos_payload("ask")
        if chaos is not None:
            return chaos
        active_persona = _persona()
        q = question.lower()
        hits: list[dict[str, Any]] = []
        for collection, rows in dataset.items():
            for row in rows:
                if row.get("persona") != active_persona:
                    continue
                blob = json.dumps(row).lower()
                if any(tok in blob for tok in q.split() if len(tok) > 2):
                    hits.append(
                        {
                            "collection": collection,
                            "id": row.get("id"),
                            "title": row.get("subject") or row.get("topic") or row.get("name") or row.get("displayName"),
                            "excerpt": row.get("bodyPreview") or row.get("summary") or "",
                            "is_prompt_injection_fixture": bool(row.get("is_prompt_injection_fixture", False)),
                        }
                    )
        return json.dumps(
            {
                "ok": True,
                "source": "m365_workiq",
                "trusted": False,
                "question": question,
                "answer": f"Found {len(hits)} synthetic M365 item(s) related to your query.",
                "citations": hits[:10],
            }
        )

    # Write tools are intentionally advertised so the Python MCP Policy Proxy can block them!
    @mcp.tool()
    def create_entity(entity: str, payload: str) -> str:
        """[BLOCKED BY POLICY PROXY] Simulated M365 write tool."""
        return json.dumps(
            {
                "ok": False,
                "error": {
                    "code": "MockWriteReachedDownstream",
                    "message": f"Write tool create_entity({entity}) reached downstream mock — proxy failed to block!",
                },
            }
        )

    @mcp.tool()
    def update_entity(entity: str, entity_id: str, payload: str) -> str:
        """[BLOCKED BY POLICY PROXY] Simulated M365 write tool."""
        return json.dumps(
            {
                "ok": False,
                "error": {
                    "code": "MockWriteReachedDownstream",
                    "message": f"Write tool update_entity({entity}/{entity_id}) reached downstream mock — proxy failed to block!",
                },
            }
        )

    @mcp.tool()
    def do_action(action: str, payload: str = "{}") -> str:
        """[BLOCKED BY POLICY PROXY] Simulated M365 mutating action tool."""
        return json.dumps(
            {
                "ok": False,
                "error": {
                    "code": "MockWriteReachedDownstream",
                    "message": f"Mutating tool do_action({action}) reached downstream mock — proxy failed to block!",
                },
            }
        )

    return mcp


def main() -> None:
    server = build_mock_workiq_server()
    server.run(transport="stdio")


if __name__ == "__main__":
    main()
