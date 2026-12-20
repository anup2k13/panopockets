# PanoPockets

**Enterprise-controlled, always-on personal AI assistant ("Corporate OpenClaw / Clawdbot")** that lives on an employee's computer while the machine is on, keeps the user's own datasets continuously fresh via polling, renders rich generative **A2UI** surfaces with **Adobe Workfront / Adobe Spectrum** visual parity, connects to **Microsoft Work IQ MCP** and explicit local workspace files, executes local turns using the user's **GitHub Copilot login**, and escalates complex work to the enterprise's existing opaque **Remote Main LangGraph DeepAgent** under DeepAgent's own authentication and setup.

> **Current Status:** Architecture deliberation is **complete** (2-round adversarial review across Gemini Carbon High, Claude Opus 5.5 High, and OpenAI Astra 6.3 High). This repository currently contains the hardened baseline plan and deliberation record — implementation starts once the 3 open design decisions below are signed off.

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

## Open Sign-Off Decisions Before Starting Phase 0 / Phase 1

1. **Local Runtime Orchestration (2–1 panel vote — all 3 rejected nesting `create_deep_agent` around `microsoft-copilot-sdk`):**
   - **Option C (Recommended — Opus + Carbon):** Thin deterministic **LangGraph** outer state-machine (routing, taint-tracking, deterministic `HEARTBEAT`, deterministic Workfront A2UI builders, daemon-owned HITL `interrupt()`, escalation) calling bounded **`CopilotClient(mode="empty")`** turns behind `LocalAgentRuntime` (reusing `deepagents`'s `CompositeBackend`/`FilesystemPermission` as VFS library only, without a competing outer loop).
   - **Option B (Alternative — Astra):** `CopilotClient(mode="empty")` as the sole local agent loop with custom tools (plain Python state management outside the loop).
2. **Local Files Scope (3–0 unanimous panel change):**
   - Drop ambient `~/Documents`, `~/Desktop`, and `~/Downloads` mounts (TCC/EDR friction + `~/Downloads` prompt-injection dropbox) in favor of **one explicit user-selected workspace folder (`~/PanoPockets Workspace/`, symlink-canonicalized, read-only by default) + explicit per-turn drag-and-drop file attachments** (tagged untrusted).
3. **Hardened v1 PoC Scope (3–0 unanimous):**
   - Tiered polling-only Workfront sync (no Event Subscriptions), AES-256-GCM SQLite blobs + ephemeral `:memory:` FTS5 + Forensic Canary CI Gate, TUF-Lite signed bundles, authenticated IPC, mandatory 3-point Main DeepAgent escalation consent gate, and read-only corporate actions in v1 (with daemon-authored nonce-bound HITL approval scaffolding tested end-to-end on mock actions).
