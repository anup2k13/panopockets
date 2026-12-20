# PanoPockets

**Enterprise-controlled, always-on personal AI assistant ("Corporate OpenClaw / Clawdbot")** that lives on an employee's computer while the machine is on, keeps the user's own datasets continuously fresh via polling, renders rich generative **A2UI** surfaces with **Adobe Workfront / Adobe Spectrum** visual parity, connects to **Microsoft Work IQ MCP** and explicit local workspace files, executes local turns using the user's **GitHub Copilot login**, and escalates complex work to the enterprise's existing opaque **Remote Main LangGraph DeepAgent** under DeepAgent's own authentication and setup.

> **Current Status:** **CONFIRMED & LOCKED (2026-12-20).** Architecture deliberation (2-round adversarial review across Gemini Carbon High, Claude Opus 5.5 High, and OpenAI Astra 6.3 High) and owner sign-off are **complete**. Ready to start **Phase 0 (Gate-0 Copilot SDK Spike & Toolchain Bootstrap)** in a future build session.

---

## Documentation Index

| Document | Purpose |
| :--- | :--- |
| **[`docs/PLAN.md`](docs/PLAN.md)** | **Master Architecture & Implementation Blueprint** — complete requirements matrix, threat model, TUF-Lite control plane, 10 hexagonal adapter ports, local runtime & concurrency design, zero-plaintext encrypted storage + `:memory:` FTS5, polling-only Workfront sync (no Event Subscriptions), Work IQ MCP proxy, 3-point Main DeepAgent escalation privacy gate, deterministic Workfront Spectrum A2UI catalog, failure-simulating sandbox, Phase 0–9 build roadmap, and Week-1 Office Readiness Gate. |
| **[`docs/ARCHITECTURE_DELIBERATION.md`](docs/ARCHITECTURE_DELIBERATION.md)** | **Multi-Model Discussion Room Record** — full 2-round critique and consensus across Gemini Carbon (High), Claude Opus 5.5 (High), and OpenAI Astra 6.3 (High), including the 7 P0 flaws caught before coding and Round 2 vote tallies. |

---

## Core Architectural Principles

1. **One local agent loop, one capability broker, one authoritative enterprise boundary, deterministic rendering of business facts.**
2. **Locked central control with honest threat modeling:** End users have zero local configuration UI; signed TUF-Lite bundles prevent tampering and rollback, while real authorization, scopes, egress, and mutations are enforced server-side.
3. **Strict dual-auth split:** Local turns use the user's GitHub Copilot login behind a swappable `LocalAgentRuntime` port (with a 1-line Legal fallback to a corporate LLM gateway); escalations invoke the Remote Main DeepAgent *as-is* under Main DeepAgent's own credentials and models.
4. **100% user-owned, zero-plaintext-at-rest local vault:** Per-user partitioned vault bound to opaque `(issuer, tenant, subject)` principal IDs, AES-256-GCM encrypted SQLite blobs + checkpoints, ephemeral `:memory:` FTS5 hydrated on unlock and wiped on sign-out, verified by a **Forensic Canary CI Gate**.
5. **Polling-only Workfront freshness (Event Subscriptions NOT enabled):** Tiered 60s delta + `/count` drop trigger + paginated `ID,lastUpdateDate` Tombstone Manifest diff + sibling datasets + projected content hashes so hard deletes, unassignments, and permission revocations never leave "ghost records."
6. **Personal Mac PoC → Office Laptop Migration by design:** Built on a personal macOS laptop with **100% synthetic data**, 10 clean hexagonal adapter ports, an executable failure-simulation sandbox, and exhaustive office integration docs (`docs/`).

---

## Locked-In Architecture Decisions (Owner Confirmed — 2026-12-20)

1. **Local Runtime Orchestration — Option C Confirmed:**
   - Thin deterministic **LangGraph** outer state-machine (routing, taint-tracking, deterministic `HEARTBEAT`, deterministic Workfront A2UI builders, daemon-owned HITL `interrupt()`, escalation) calling bounded **`CopilotClient(mode="empty")`** turns behind `LocalAgentRuntime` (reusing `deepagents`'s `CompositeBackend`/`FilesystemPermission` as VFS library only, without nesting two agent loops). Includes a 1-line Admin `policy.yaml` fallback to `CorporateGatewayRuntime` (Option A) if Enterprise Legal blocks M365→Copilot.
2. **Local Files Scope — Explicit Workspace + Drag-Drop Confirmed:**
   - Ambient `~/Documents`, `~/Desktop`, and `~/Downloads` mounts are **dropped**. Local file access is scoped strictly to **one explicit user-selected workspace folder (`~/PanoPockets Workspace/`, symlink-canonicalized, read-only by default) + explicit per-turn drag-and-drop file attachments** (tagged untrusted).
3. **Hardened v1 PoC Scope — Confirmed:**
   - Polling-only tiered Workfront sync (Adobe Workfront Event Subscriptions are **NOT** enabled), AES-256-GCM SQLite blobs + checkpoints + ephemeral `:memory:` FTS5 + **Forensic Canary CI Gate**, **TUF-Lite** signed bundles, authenticated IPC, mandatory **3-point Main DeepAgent escalation consent gate**, read-only live corporate connectors (with daemon-authored nonce-bound HITL approval cards tested end-to-end on mock actions), and exhaustive office laptop integration documentation (`docs/`).

---

## Starting the Build in a Future Session

Start directly at **[`docs/PLAN.md` — Phase 0 (Gate-0 Feasibility Spike & Toolchain Bootstrap)](docs/PLAN.md#phase-0--gate-0-feasibility-spike--toolchain-bootstrap-day-1)**:
1. Read `docs/PLAN.md` completely (all architecture decisions above are locked — no need to re-open deliberation).
2. Execute **Phase 0** (`pyproject.toml`, `uv` venv, `ui/package.json`, and `scripts/spike_copilot_sdk.py` Gate-0 verification).
3. Proceed sequentially through **Phases 1 → 9**, treating the Vertical Slice (Phase 5) and Forensic Canary CI Gate (`0` plaintext hits) as mandatory verification gates.
4. *(Tooling note)* Route any future Claude/OpenAI model calls through `opencode run` (e.g., `opencode run --model claude-agent/opus#high`, `opencode run --model openai/gpt-6.3-astra#high`) so local usage tracking stays accurate, and run the `modern-web-guidance` skill before writing `ui/` code in Phase 7.
