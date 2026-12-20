# PanoPockets — Multi-Model Architecture Deliberation Record

**Panelists:**
- **Gemini Carbon (High)** — Antigravity (`Gemini Carbon (High)`)
- **Claude Opus 5.5 (High)** — Claude Agent (`claude-opus-5-5`, `--effort high`)
- **OpenAI Astra 6.3 (High)** — OpenAI Codex (`gpt-6.3-astra`, `reasoning_effort=high`)
- **Moderator / Synthesizer:** Gemini Neon (XHigh)

**Format:** Two-round adversarial architecture review:
- **Round 1:** Independent principal-engineer critique of the initial architecture proposal (prior to writing production code).
- **Round 2:** Live cross-examination after injecting the confirmed enterprise constraint: **Adobe Workfront Event Subscriptions are NOT enabled in the target environment.**

---

## 1. Executive Verdict Progression

| Panelist | Round 1 Verdict | Round 2 Verdict (Post-Revisions) |
| :--- | :--- | :--- |
| **Claude Opus 5.5 (High)** | Major Rethink Needed (scoped) | **Approved for Hardened v1 PoC** (Enterprise rollout gated on Week-1 checklist) |
| **Gemini Carbon (High)** | Approve with Major Changes | **Approved for Hardened v1 PoC** (Enterprise rollout gated on Week-1 checklist) |
| **OpenAI Astra 6.3 (High)** | Major Rethink Needed | **Approved with Changes for v1 PoC** (Enterprise rollout gated) |

**Unanimous Assessment:** All three architects praised the product vision, the strict local-vs-remote Main DeepAgent split, and the deterministic Workfront Spectrum A2UI catalog — and all three independently surfaced the **exact same 7 P0 architectural traps** before production code was written.

---

## 2. The 7 Unanimous P0 Flaws Caught Before Building

1. **Agent-Inside-An-Agent Impedance Mismatch (`create_deep_agent` wrapping `microsoft-copilot-sdk`):**
   - `microsoft-copilot-sdk` is a stateful JSON-RPC agent runtime with its own session/tool loop, not a stateless chat completions endpoint. Wrapping it as a fake LangChain `BaseChatModel` inside `create_deep_agent` causes competing tool loops, state desync, double compaction, and (without `mode="empty"`) built-in Copilot tools bypassing outer `FilesystemPermission` checks (which default to permitting unmatched operations).
   - **Legal/DPA Flag (Opus + Astra):** Sending M365/Work IQ & Workfront content into GitHub Copilot models crosses a vendor data-processing boundary requiring Enterprise Legal approval — necessitating a swappable `LocalAgentRuntime` port.
2. **Encryption-at-Rest Plaintext Leaks:**
   - Encrypting SQLite snapshot blobs with AES-256-GCM while indexing plaintext in on-disk FTS5 leaks sensitive text into FTS5 shadow tables (`*_data`, `*_idx`, `*_docsize`) and WAL files.
   - Materializing `/datasets/` on disk via `FilesystemBackend`, unencrypted LangGraph checkpoints (`SqliteSaver`), and Copilot CLI session transcripts under `~/.copilot` all create plaintext leaks on SSD.
   - Windows Credential Manager caps entries at 2,560 bytes (store **only** a 32-byte master key + `HKDF-SHA256`), and macOS Keychain ACLs require a signed bundle in production.
3. **Hostile Local Admin Threat Model & Bundle Rollback Attacks:**
   - Ed25519 prevents MITM and unauthorized edits by standard users, but cannot stop a hostile local administrator — true authorization, egress, and mutations must be enforced server-side.
   - Bare manifest signing allows rollback/freeze attacks and lacks key rotation. Upgraded to **TUF-Lite** (monotonic `bundle_version`, `issued_at`/`expires_at` offline grace lease → read-only degrade, dual Ed25519 rotation keys).
4. **Workfront `MAX(lastUpdateDate)` Misses Hard Deletes, Unassignments & Permission Revocations:**
   - Deleting, unassigning, or unsharing a Workfront record leaves `MAX(lastUpdateDate)` unchanged, creating stale **"ghost records"** that violate *"all data must be user's own."*
   - Child objects (`NOTE`, `APRV`, `ASSGN`) and custom-form (`DE:`) fields don't reliably bump parent `PROJ.lastUpdateDate`; Workfront caps queries at 2,000 objects; orgs have custom statuses.
5. **Localhost FastAPI Port Exposure (CSRF / DNS Rebinding):**
   - Unauthenticated `127.0.0.1` ports are reachable by malicious browser tabs and local processes. Replaced with authenticated native IPC (UDS + per-launch token in packaged app; per-boot 256-bit token + strict `Origin`/`Host` checks in dev; zero tokens in SSE URLs).
6. **Prompt-Injection "Lethal Trifecta", Spoofable HITL & A2UI `sendDataModel`:**
   - Private data + untrusted inbound content (emails, Teams, Workfront comments, `~/Downloads`) + outbound escalation/mutations creates an exfiltration chain.
   - LLM must never author HITL card parameters or text; daemon owns immutable `ActionIntent`s bound to CSPRNG nonce + canonical param hash + expiry.
   - A2UI `sendDataModel` must be disabled by default; arbitrary remote `Image` URLs blocked; links allowlisted.
7. **Supply-Chain Hole (`npx -y @microsoft/workiq mcp`), Corporate TLS & Four-Identity Drift:**
   - Runtime `npx -y` downloads mutable unpinned npm packages and breaks behind corporate firewalls/TLS proxies. Banned in favor of pinned/vendored Work IQ behind a Python MCP Policy Proxy + `truststore` + `NODE_EXTRA_CA_CERTS`.
   - Four auth domains (Automation Auth, GitHub Copilot, Entra/Work IQ, Main DeepAgent) must bind explicitly via opaque `(issuer, tenant, subject)` + `session_generation` counter rather than unsalted `sha256(email)`.

---

## 3. Round 2 Cross-Examination & Final Consensus Tallies

| Topic | Vote | Resolved Consensus |
| :--- | :---: | :--- |
| **Polling-Only Workfront Sync** *(No Event Subscriptions)* | **3–0 Unanimous** | **Tiered Polling** behind `DatasetSyncProvider`: T1 Hot Delta (60s + jitter, overlap window, server cursor) + T1b `/count` drop sentinel → T2 Paginated `ID,lastUpdateDate` Tombstone Manifest (`ID_Sort=asc`, `$$LIMIT=2000`, never purge on incomplete page) → T3 Sibling Datasets (`projects`, `tasks`, `issues`, `approvals`, `notes`) + projected field/custom-form content hashes → Daily reconcile. Central dirty-ID change-detector documented for >100-user fleets. |
| **Local Agent Runtime** | **2–1 (Option C)**<br>*(Opus + Carbon: C; Astra: B)* | **Option C (Recommended):** Thin deterministic **LangGraph** outer state-machine owning routing, taint-tracking, deterministic `HEARTBEAT`, deterministic Workfront A2UI builders, daemon-owned HITL `interrupt()`, and escalation, calling bounded **`CopilotClient(mode="empty")`** turns behind `LocalAgentRuntime` (reusing `deepagents` `CompositeBackend`/`FilesystemPermission` as VFS library only). **Option A Legal Fallback** via 1-line signed `policy.yaml` switch to `CorporateGatewayRuntime`. Mandatory **Gate-0 Copilot SDK spike** first.<br>**Astra's Dissent (Option B):** Prefers `CopilotClient(mode="empty")` as the sole local agent loop with plain Python managing sync/auth/HITL/A2UI outside the loop, deferring local LangGraph until durable local workflows require it. |
| **Encrypted Local Storage** | **3–0 Unanimous**<br>*(Opus switched to Carbon)* | Vanilla SQLite WAL + **AES-256-GCM encrypted record/diff/checkpoint/memory blobs** + **ephemeral `:memory:` FTS5** hydrated asynchronously on unlock and wiped on sign-out + in-memory `EncryptedMemoryBackend` for `/datasets/` and `/memory/` + 32-byte Keychain/DPAPI master key (`HKDF-SHA256`) + **Forensic Canary CI Gate** (`0` plaintext hits allowed). SQLCipher kept as documented escape hatch only if user index exceeds ~200 MB. |
| **Local `/user-files/` Scope** | **3–0 Unanimous**<br>*(Carbon & Astra conceded to Opus)* | Drop ambient `~/Documents`, `~/Desktop`, `~/Downloads` mounts. Allow **one explicit user-selected workspace folder (`~/PanoPockets Workspace/`, symlink-canonicalized, read-only default) + explicit per-turn drag-and-drop file attachments** (tagged untrusted). |
| **Main DeepAgent Escalation Privacy Gate** | **3–0 Unanimous** | **Mandatory 3-Point Contract:** (1) Daemon-built minimal redacted envelope (≤16 KB, secret/PII redaction, block `Confidential+`), (2) Daemon-rendered preview consent card bound to `sha256(canonical_payload) + nonce + expiry + principal_id` (tainted turns always require fresh consent), (3) Detached `Last-Event-ID`-resumable execution + signed caller attribution & audit receipt. |
| **Workfront A2UI & Actions** | **3–0 Unanimous** | Deterministic Python Workfront Spectrum builders own 100% of business facts (with dynamic org custom status metadata) in `<5ms`; LLM writes narrative & selects views only. v1 live corporate actions are **read-only**, with daemon-authored nonce-bound HITL approval scaffolding tested end-to-end against mock actions. |
| **Control Plane, IPC, Work IQ & TLS** | **3–0 Unanimous** | TUF-Lite signed bundles; authenticated UDS / per-boot 256-bit IPC token + strict `Origin`/`Host` validation; pinned/vendored Work IQ behind Python MCP Policy Proxy; `truststore` + `NODE_EXTRA_CA_CERTS` wired from Day 1. |

---

## 4. Final Owner Sign-Off (Confirmed — 2026-12-20)

All three open architectural decisions were confirmed by the project owner to lock [`PLAN.md`](PLAN.md) before starting implementation in a subsequent session:
1. **Local Runtime:** **Option C confirmed** (thin deterministic LangGraph shell + bounded `CopilotClient(mode="empty")` worker behind `LocalAgentRuntime`, with 1-line Option A Legal fallback).
2. **Local Files Scope:** **Confirmed** — explicit `~/PanoPockets Workspace/` + per-turn drag-and-drop attachments (ambient `~/Documents`, `~/Desktop`, `~/Downloads` dropped).
3. **Hardened v1 PoC Scope:** **Confirmed** — polling-only tiered Workfront sync (no Event Subscriptions), AES-GCM + ephemeral `:memory:` FTS5 + Forensic Canary CI Gate, TUF-Lite, 3-point escalation consent gate, read-only live corporate actions with mock HITL testing, and complete office integration docs.
