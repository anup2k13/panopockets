# PanoPockets — Master Architecture & Implementation Plan

**Version:** 1.0 (Post-Deliberation Hardened Consensus Blueprint)  
**Target Environment:** Personal macOS Laptop PoC (100% synthetic data) → Enterprise Office Laptop Integration (macOS & Windows)  
**Status:** **CONFIRMED & LOCKED (2026-12-20)** — Ready to execute starting at **Phase 0** in a future build session.

> **Confirmed Owner Sign-Off Decisions:**
> 1. **Local Runtime:** **Option C** locked in (thin deterministic LangGraph outer state-machine + bounded `CopilotClient(mode="empty")` turns behind `LocalAgentRuntime`, reusing `deepagents` `CompositeBackend`/`FilesystemPermission` as VFS library only; 1-line `policy.yaml` fallback to Option A `CorporateGatewayRuntime`).
> 2. **Local Files Scope:** Explicit user-selected workspace (`~/PanoPockets Workspace/`, symlink-canonicalized, read-only default) + per-turn drag-and-drop file attachments (tagged untrusted); ambient `~/Documents`, `~/Desktop`, `~/Downloads` mounts dropped.
> 3. **Hardened v1 PoC Scope:** Polling-only tiered Workfront sync (Event Subscriptions NOT enabled), AES-256-GCM SQLite blobs + checkpoints + ephemeral `:memory:` FTS5 + Forensic Canary CI Gate, TUF-Lite signed bundles, authenticated IPC, mandatory 3-point Main DeepAgent escalation consent gate, read-only live corporate connectors (mock HITL approval testing), and exhaustive office integration docs.

---

## Table of Contents

1. [Executive Summary & Product Vision](#1-executive-summary--product-vision)
2. [Requirements Matrix & Explicit v1 Boundaries](#2-requirements-matrix--explicit-v1-boundaries)
3. [Honest Threat Model & Security Architecture](#3-honest-threat-model--security-architecture)
4. [Three-Plane System Architecture, Hexagonal Ports & Directory Layout](#4-three-plane-system-architecture-hexagonal-ports--directory-layout)
5. [Local Agent Runtime & Multi-Lane Concurrency Design](#5-local-agent-runtime--multi-lane-concurrency-design)
6. [Encrypted User-Own Data Plane (Zero Plaintext Leaks)](#6-encrypted-user-own-data-plane-zero-plaintext-leaks)
7. [Polling-Only Workfront Sync Engine (No Event Subscriptions)](#7-polling-only-workfront-sync-engine-no-event-subscriptions)
8. [Microsoft Work IQ MCP, Local Files Broker & Remote Main DeepAgent Escalation](#8-microsoft-work-iq-mcp-local-files-broker--remote-main-deepagent-escalation)
9. [Generative UI via A2UI & Adobe Workfront Spectrum Catalog](#9-generative-ui-via-a2ui--adobe-workfront-spectrum-catalog)
10. [Executable Contract & Failure-Simulation Sandbox](#10-executable-contract--failure-simulation-sandbox)
11. [Phased Implementation Roadmap (Phase 0 – Phase 9)](#11-phased-implementation-roadmap-phase-0--phase-9)
12. [Office Laptop Migration & Week-1 Enterprise Readiness Gate](#12-office-laptop-migration--week-1-enterprise-readiness-gate)

---

## 1. Executive Summary & Product Vision

**PanoPockets** is an experimental, enterprise-governed, always-on personal AI assistant (**Corporate OpenClaw / Clawdbot equivalent**) that runs on an employee's machine for as long as the machine is on, alongside the organization's existing web app and opaque **Remote Main LangGraph DeepAgent**.

Unlike a browser-embedded floating widget (which the office web app already has), PanoPockets is a **standalone desktop personal assistant** with four defining properties:

1. **Always-On Personal Context:** Continuously syncs the logged-in user's own datasets via polling (1-minute hot cadence), monitors Workfront changes deterministically, connects to Microsoft 365 via **Microsoft Work IQ MCP**, and reads explicitly authorized local workspace files / per-turn attachments.
2. **Zero End-User Self-Configuration:** Platform/IT administrators centrally own, version, and cryptographically sign all skills (`skills/*.md`), prompts (`SOUL.md`, `HEARTBEAT.md`), host allowlists, connector configs, and routing rules. Employees authenticate and use the assistant — they cannot modify endpoints, skills, or policies locally.
3. **Strict Dual-Auth & Execution Split:**
   - **Local reasoning turns** execute using the employee's **GitHub Copilot login** (`microsoft-copilot-sdk` in strict `mode="empty"` behind a swappable `LocalAgentRuntime` port, with a 1-line Legal fallback to a corporate LLM gateway).
   - **Complex escalations** invoke the existing **Remote Main DeepAgent as-is** under **Main DeepAgent's own credentials, models, and backend**, passing a daemon-assembled, redacted, user-approved context envelope.
4. **Workfront-Native Generative UI (A2UI):** Renders rich declarative **A2UI** surfaces (`@a2ui/react` + `@a2ui/web_core`) where Adobe Workfront datasets look and behave like native **Adobe Workfront / Adobe Spectrum** components — built deterministically from authoritative local data so business numbers, dates, statuses, and condition lights can never be hallucinated.

Because the build happens on a **personal macOS laptop** before migrating to an **office laptop**, every external boundary sits behind a clean **hexagonal port (10 swappable adapters)** backed by a **failure-simulating contract sandbox** using 100% synthetic data, accompanied by exhaustive office integration documentation.

---

## 2. Requirements Matrix & Explicit v1 Boundaries

| # | User Requirement | Hardened Consensus Design |
|---|---|---|
| 1 | **Standalone always-on desktop assistant** (runs while computer is on; not a browser widget) | Lightweight desktop tray/menu-bar app + single-instance background Python `asyncio` daemon installed via `launchd` (macOS), Task Scheduler (Windows), or `systemd` (Linux), with sleep/wake coalescing & App Nap awareness. |
| 2 | **Zero end-user self-configuration** (central IT control system) | Locked UI with zero settings/skill/endpoint editing screens; **TUF-Lite** signed control plane bundles (dual Ed25519 keys, monotonic `bundle_version`, `expires_at` offline grace lease → read-only degrade); honest threat model pairing client deterrence with server-side enforcement. |
| 3 | **Existing corporate Automation Authorization System** | Pluggable `AutomationAuthProvider` port minting short-lived, per-user, audience- and scope-restricted delegated tokens server-side (zero long-lived service keys on laptops). |
| 4 | **Dual-auth split:** Local = user's GitHub Copilot login; Remote = Main DeepAgent's own setup | `LocalAgentRuntime` adapter wrapping `CopilotClient(mode="empty")` for bounded local turns (swappable via 1-line `policy.yaml` flag to `CorporateGatewayRuntime` if Legal restricts M365→Copilot); `MainDeepAgentProvider` calls Remote Main DeepAgent under Main's own auth without ever forwarding Copilot tokens. |
| 5 | **Local orchestration + local files access** | **Option C (Recommended, 2–1 panel vote):** Thin deterministic **LangGraph** outer state-machine + bounded `CopilotClient(mode="empty")` turns (reusing `deepagents` `CompositeBackend`/`FilesystemPermission` as VFS library only — never nesting two agent loops). Local files scoped to **one explicit user-selected workspace folder (`~/PanoPockets Workspace/`, symlink-canonicalized, read-only default) + per-turn drag-and-drop attachments** (tagged untrusted). *(Option B alternative: `CopilotClient(mode="empty")` as sole local loop.)* |
| 6 | **Microsoft Work IQ MCP** (instead of custom Outlook/Teams connectors) | Pinned/vendored `@microsoft/workiq` MCP server (runtime `npx -y` banned) behind a Python **MCP Policy Proxy** enforcing OData path allowlists, `$top`/`$select` caps, read-only default, and error-in-200 handling. Optional Slack plugin remains off unless enabled in signed `connectors.yaml`. |
| 7 | **1-minute `last_updated` polling per user dataset (NO Workfront Event Subscriptions)** | Tiered polling behind `DatasetSyncProvider`: **T1 Hot Delta (60s + jitter)** + `/count` drop trigger → **T2 Tombstone Manifest** (`fields=ID,lastUpdateDate&ID_Sort=asc&$$LIMIT=2000`) catching hard deletes, unassignments, and permission revocations → **T3 Sibling Datasets + Projected Content Hash** → Daily reconcile. Central dirty-ID change-detector documented as >100-user fleet escape hatch. |
| 8 | **All data on user's machine must be strictly the user's own** | Per-user partitioned vault under `~/.panopockets/users/<opaque_principal_id>/` bound to `(issuer, tenant, subject)` + session generation counter; AES-256-GCM encrypted SQLite blobs + checkpoints + ephemeral `:memory:` FTS5 rebuilt on unlock and wiped on sign-out; delegated fetches only; verified by Forensic Canary CI Gate. |
| 9 | **Generative UI with A2UI + deep Adobe Workfront visual parity** | `@a2ui/react` + `@a2ui/web_core` behind an internal catalog adapter; deterministic Python Workfront Spectrum builders own 100% of business facts (including dynamic org/group custom status metadata) in `<5ms`; LLM provides narrative & view choice only; `sendDataModel` disabled; remote images blocked; links allowlisted. |
| 10 | **Multi-lane non-blocking concurrency** | Dedicated isolated execution lanes across interactive chats, serialized per-thread state, coalesced Workfront sync, single-writer SQLite WAL + read pool, sandboxed document parsing, supervised MCP/Copilot subprocesses, detached resumable escalations, deterministic heartbeats, and bounded SSE client buffers. |
| 11 | **Personal laptop build → detailed office laptop integration docs** | 100% synthetic personal sandbox with failure simulations + automated conformance suite + exhaustive `docs/` office migration manuals and Week-1 Enterprise Readiness Gate checklist. |

### Explicit Non-Goals / Deferred Beyond Hardened v1 PoC
- **Live corporate mutations (Workfront/Work IQ writes):** v1 is **read-only** for live corporate connectors. Nonce-bound daemon-authored HITL approval cards (`ActionAuthorizer`) are built and verified end-to-end against **mock actions** and **escalation consent previews** first.
- **Fleet-scale central Workfront change-detector (>100 users):** Modeled behind `DatasetSyncProvider` and specified in docs; not deployed for the personal PoC.
- **Signed/notarized macOS `.app` installer & Windows MSIX/DPAPI packaging:** `KeyStorePort` and OS service templates are designed for both platforms from Day 1, while actual enterprise code signing, notarization, MDM PPPC profiles, and Windows packaging are deferred to office pilot rollout.
- **Unrestricted ambient mounts (`~/Documents`, `~/Desktop`, `~/Downloads`):** Explicitly excluded in v1 per unanimous 3–0 security review.

---

## 3. Honest Threat Model & Security Architecture

### 3.1 Three Distinct Control Guarantees (No Security Theater)

| Security Property | Enforced By | Achievable? |
|---|---|---|
| Employees cannot edit skills, prompts, routes, or connectors in the app UI | Locked UI + zero config endpoints on daemon | **Yes** |
| Standard users & network attackers cannot inject unsigned/stale/rolled-back config bundles | TUF-Lite signed Control Plane + pinned root metadata + MDM managed prefs | **Yes** |
| A hostile local OS administrator cannot bypass corporate data access or mutations | **Server-side enforcement** via Automation Auth scopes, Workfront ACLs, Enterprise Policy Gateway, and Main DeepAgent auth | **Only server-side** — client locking is deterrence & supply-chain integrity, *never* sole authorization |

### 3.2 TUF-Lite Control Plane Bundle Protocol

Bare Ed25519 manifest signing is vulnerable to **rollback attacks** (replaying an older valid bundle with looser allowlists), **freeze attacks**, and **key-compromise bricking**. PanoPockets uses a **TUF-Lite** metadata hierarchy (implemented with `python-tuf` or strict TUF-Lite verification schema):

- **Key Hierarchy (Dual-Key / Threshold Rotation):**
  - `root.json` (versioned, pinned via MDM/install bootstrap): authorizes offline **Root Key(s)** and delegates to a rotatable **Release/Targets Key** and short-lived **Timestamp Key**. Supports seamless key rotation and emergency revocation without bricking deployed daemons.
- **Signed Bundle Metadata (`manifest.json` + `timestamp.json` + `signatures/`):**
  - `bundle_version`: strictly **monotonic integer** persisted in local verified state (daemon refuses any `bundle_version < current_verified_version`).
  - `min_daemon_version`: SemVer floor preventing incompatible old daemons from running new policies.
  - `tenant_id` & `environment`: prevents cross-environment bundle replay (`sandbox` vs. `staging` vs. `prod`).
  - `issued_at` (UTC) and `expires_at` (UTC, e.g., 24h timestamp freshness / 72h offline grace lease).
  - `files`: map of relative path → `{ sha256, size_bytes }` covering `SOUL.md`, `HEARTBEAT.md`, `policy.yaml`, `deepagent.yaml`, `automation_auth.yaml`, `connectors.yaml`, `skills/*.md`, and pinned Work IQ artifact digest.
- **Activation & Offline Degradation:**
  1. Download to staging directory → verify root chain, monotonic `bundle_version`, `tenant_id`, `expires_at`, and exact file set (reject modified, missing, or unexpected extra files).
  2. Atomically swap active bundle reference in memory; re-fetch on schedule / startup (no theater 5-minute disk re-hash of already-loaded memory state).
  3. **Offline Grace Lease:** If Control Plane is unreachable beyond `expires_at`, daemon degrades cleanly to **Read-Only Offline Mode** (view locally cached encrypted data only; zero LLM tool calls, zero mutations, zero Main DeepAgent escalations) until a fresh valid timestamp is verified.

### 3.3 Four-Identity Principal Binding & Account-Switch Isolation

PanoPockets interacts with **four distinct auth domains** that must never drift or cross-contaminate:

1. **Corporate Automation Authorization Identity** (`issuer`, `tenant_id`, `subject_oid`) — authoritative corporate principal.
2. **GitHub Copilot Identity** (`github_login`, `enterprise_slug` / EMU binding) — verified against Admin-approved org/enterprise policy; forbids silent fallback to random CLI env vars (`GITHUB_TOKEN`).
3. **Microsoft Entra / Work IQ Delegated Identity** (`entra_tenant_id`, `entra_oid`) — must match corporate tenant & mapped user principal.
4. **Remote Main DeepAgent Execution Identity** — Main's own service/backend setup, paired with a signed caller-attribution claim (`issuer`, `tenant_id`, `subject_oid`) for audit.

**Partitioning & Generation Counter:**
- Local vault directory uses an **opaque principal key**: `HMAC-SHA256(install_salt, f"{issuer}|{tenant_id}|{subject_oid}")[:24]` (never unsalted `sha256(email)`).
- Every active session holds a strictly increasing **`session_generation` integer**. Every background poll, MCP call, streaming escalation, DB write, and SSE event is stamped with `(principal_id, session_generation)`.
- **On Sign-Out or Account Switch:**
  1. Increment `session_generation` (all stale in-flight tasks/writes with old generation are dropped on arrival).
  2. Cancel all active sync tasks, chat turns, and SSE streams.
  3. Terminate Copilot SDK and Work IQ MCP child processes and purge ephemeral session state.
  4. Drop and zero `:memory:` FTS5 connections, close SQLite handles, evict derived `HKDF` keys from RAM.
  5. Keep per-user vaults completely isolated on disk; optionally purge on lock/switch per policy.

### 3.4 Authenticated Local IPC (Zero Open Unauthenticated TCP Port)

- **Production / Packaged Target:** Native WebView shell (Tauri / `pywebview`) talking to the daemon over a **Unix Domain Socket (`0600` perms, `~/.panopockets/run/daemon.sock`)** on macOS/Linux or a **User-ACL Named Pipe** on Windows, authenticated by a per-launch **256-bit CSPRNG IPC bearer token** passed via stdin/pipe (never CLI args, never disk plaintext).
- **Development Browser Mode (`vite dev`):** Loopback-only (`127.0.0.1`) bound to a **per-boot 256-bit IPC bearer token** exchanged via `HttpOnly; SameSite=Strict` session cookie or `Authorization: Bearer` header (using `fetch` streaming / `@microsoft/fetch-event-source` — **NEVER** putting tokens in SSE query strings!), plus strict `Host` (`127.0.0.1:<port>`) and `Origin` allowlist checks rejecting any foreign origin or DNS rebinding host header.

### 3.5 Prompt-Injection "Lethal Trifecta" & Capability Broker Defenses

Because PanoPockets handles private data (Workfront, Work IQ, local workspace) + untrusted external text (emails, Teams chats, Workfront comments, attached files) + outbound channels (escalations, future mutations, URLs), **every single tool call routes through a deterministic `CapabilityBroker`**:

1. **Provenance & Taint Tracking:** Every context chunk carries metadata `{ source, resource_id, principal_id, classification, fetched_at, trusted: bool }`. Inbound email/Teams messages, Workfront comments/notes, and user-attached files are always tagged `untrusted / tainted`.
2. **Taint-Gated Egress:** If a conversation turn ingests *any* tainted input, outbound escalations and state-changing proposals **always** require fresh explicit user confirmation via a daemon-rendered card (no silent auto-escalation or cached session bypass).
3. **Daemon-Authored HITL Approval Cards (`ActionAuthorizer`):**
   - The LLM may only call `propose_action(action_type, canonical_params)` — it can **never** directly execute a mutation or author the approval card's displayed text.
   - The daemon validates the action against Admin policy, generates an immutable `ActionIntent` containing `{ intent_id, csprng_nonce, principal_id, action_type, canonical_params, params_sha256, target_revision, expires_at }`, and renders the trusted `ActionApprovalCard` deterministically from the intent.
   - When the user clicks Approve, the daemon verifies `nonce`, `principal_id`, `params_sha256`, `expires_at`, and single-use consumption before executing idempotently and writing an audit receipt.
4. **Memory Poisoning Defense:** `MEMORY.md` / user preferences are strictly separated from Admin-signed `SOUL.md` / `policy.yaml` instructions. Prompts never grant permissions; agent-written notes carry provenance tags, TTLs, and cannot alter system rules.
5. **Corporate TLS Interception from Day 1:**
   - Python runtime activates `truststore.inject_into_ssl()` at startup so `httpx` / `langgraph-sdk` / `uvicorn` honor the OS corporate root CA store (Zscaler / Netskope / enterprise PKI).
   - Node subprocesses (`@microsoft/workiq`) and Copilot CLI receive explicit `NODE_EXTRA_CA_CERTS` and corporate proxy env propagation managed by the daemon.

---

## 4. Three-Plane System Architecture, Hexagonal Ports & Directory Layout

### 4.1 Three-Plane Topology

```text
┌────────────────────────────────────────────────────────────────────────────┐
│                        ENTERPRISE TRUST BOUNDARY                           │
│                                                                            │
│  ┌──────────────────────────────┐   ┌───────────────────────────────────┐  │
│  │  Admin Control Plane         │   │  Enterprise Auth & API Plane      │  │
│  │  • TUF-Lite signed bundles   │   │  • Automation Auth System (OBO)   │  │
│  │  • SOUL.md / HEARTBEAT.md    │   │  • Adobe Workfront REST API       │  │
│  │  • skills/*.md (declarative) │   │  • Microsoft 365 / Entra ID       │  │
│  │  • policy.yaml / connectors  │   │  • Remote Main LangGraph DeepAgent│  │
│  │  • Key rotation & revocation │   │    (executed as-is, own auth/LLM) │  │
│  └──────────────┬───────────────┘   └──────────────────┬────────────────┘  │
└─────────────────┼──────────────────────────────────────┼───────────────────┘
                  │ TUF-Lite verified fetch              │ Delegated per-user /
                  │ (truststore corporate TLS)           │ Main DeepAgent auth
┌─────────────────▼──────────────────────────────────────▼───────────────────┐
│                     MANAGED EMPLOYEE MACHINE (LOCAL)                       │
│                                                                            │
│  ┌──────────────────────────────────────────────────────────────────────┐  │
│  │  Locked Desktop UI (React 19 + @a2ui/react + Workfront Spectrum)     │  │
│  │  • Zero config screens • Sign-In Gate • Multi-Thread A2UI Canvas     │  │
│  │  • Live Freshness Strip • Proactive Alerts • Daemon HITL Cards       │  │
│  └───────────────────────────────▲──────────────────────────────────────┘  │
│                                  │ Authenticated IPC (UDS / per-boot token │
│                                  │ + strict Host/Origin; no URL tokens)    │
│  ┌───────────────────────────────▼──────────────────────────────────────┐  │
│  │  OS PROCESS 1: Always-On Local Daemon (Python 3.12 asyncio)          │  │
│  │                                                                      │  │
│  │  • TUF-Lite Bundle Manager & Policy Engine                           │  │
│  │  • Multi-Lane Orchestrator (Thin Deterministic LangGraph Shell)      │  │
│  │  • Capability Broker (provenance, taint, DLP redaction, budgets)     │  │
│  │  • ActionAuthorizer (daemon-owned CSPRNG nonce + param-hash HITL)    │  │
│  │  • Tiered Workfront Sync Poller (T1 60s delta + T2 Tombstone + T3)   │  │
│  │  • Stage-1 Deterministic Heartbeat Engine                            │  │
│  │  • Deterministic Workfront Spectrum A2UI Builders (<5ms)             │  │
│  │  • Detached Resumable Main DeepAgent Escalation Bridge               │  │
│  │                                                                      │  │
│  │  ┌──────────────────────────┐  ┌──────────────────────────────────┐  │  │
│  │  │ Encrypted User Vault     │  │ Local File Broker                │  │  │
│  │  │ • SQLite WAL (AES-GCM)   │  │ • Explicit ~/PanoPockets Workspace│  │  │
│  │  │ • Ephemeral :memory: FTS5│  │ • Per-turn drag-drop attachments │  │  │
│  │  │ • EncryptedMemoryBackend │  │ • realpath containment + RO def. │  │  │
│  │  │ • 32B Keychain Master Key│  │ • Tagged untrusted / tainted     │  │  │
│  │  └──────────────────────────┘  └──────────────────────────────────┘  │  │
│  └─────────────┬───────────────────────────────────────┬────────────────┘  │
│                │ JSON-RPC (mode="empty")               │ stdio MCP Proxy   │
│  ┌─────────────▼─────────────────┐      ┌──────────────▼────────────────┐  │
│  │ OS PROCESS 2: Copilot Runtime │      │ OS PROCESS 3: Work IQ MCP     │  │
│  │ (microsoft-copilot-sdk)       │      │ (pinned/vendored build only;  │  │
│  │ User's GitHub Copilot login   │      │  OData path & $top/$select    │  │
│  │ Zero ambient tools; purged    │      │  enforced by Python proxy)    │  │
│  └───────────────────────────────┘      └───────────────────────────────┘  │
│  ┌──────────────────────────────────────────────────────────────────────┐  │
│  │ OS PROCESS 4: Lightweight Menu Bar / Tray App + OS Auto-Start        │  │
│  └──────────────────────────────────────────────────────────────────────┘  │
└────────────────────────────────────────────────────────────────────────────┘
```

### 4.2 The 10 Hexagonal Adapter Ports (Personal Mock ↔ Office Drop-In)

Every external integration is programmed strictly against an abstract Python `Protocol` in `panopockets/ports/`. Production builds forbid activating sandbox mocks via user configuration (build/signed-bundle environment binding only).

| # | Port Interface | Personal Mac Sandbox Adapter | Office Laptop Production Adapter |
|---|---|---|---|
| 1 | `ControlPlaneProvider` | Local TUF-Lite mock server + CLI signer + rollback/expiry/revocation fault injection | Enterprise TUF-Lite bundle server + MDM bootstrap root metadata |
| 2 | `IdentityProvider` | Synthetic multi-persona login (`alex.rivera`, `priya.nair`) with opaque `(issuer, tenant, oid)` | Corporate SSO / IdP identity + Entra/GitHub principal mapping |
| 3 | `AutomationAuthProvider` | Mock delegated token broker (short-lived scoped JWTs, simulated expiry/revocation/403) | Existing corporate Automation Authorization System adapter |
| 4 | `KeyStoreProvider` | macOS Keychain dev namespace (`panopockets-dev`) storing 32-byte master key + HKDF | Signed-bundle macOS Keychain ACL / Windows DPAPI Credential Manager |
| 5 | `DatasetSyncProvider` | Mock Workfront REST server simulating Projects/Tasks/Issues/Approvals/Notes, custom statuses, hard deletes, revocations, 2,000-row cap, 429s, skew | Direct Adobe Workfront REST API (tiered poller) or >100-user Central Change-Detector |
| 6 | `LocalAgentRuntime` | Real `CopilotClient(mode="empty")` (when logged in) + deterministic `SandboxFakeRuntime` for offline CI | `CopilotClient(mode="empty")` (GitHub Enterprise/EMU) OR 1-line fallback `CorporateGatewayRuntime` |
| 7 | `WorkIQProvider` | Synthetic stdio MCP server (`mock_workiq_mcp.py`) behind the real Python MCP Policy Proxy | Pinned, hash-verified `@microsoft/workiq` MCP server behind the same MCP Policy Proxy |
| 8 | `MainDeepAgentProvider` | Mock LangGraph Agent Server (`/threads`, `/runs`, `/runs/stream`, resumable `Last-Event-ID`, traces, interrupts, disconnects) | Existing remote Main LangGraph DeepAgent (`langgraph-sdk` / enterprise gateway) under Main's own auth |
| 9 | `ActionAuthorizer` | Daemon-owned `ActionIntent` engine (CSPRNG nonce, canonical param hash, expiry, single-use, mock mutation execution) | Same daemon intent verifier + Enterprise Policy Gateway server-side revalidation + Touch ID / step-up auth |
| 10 | `AuditSink` | Append-only encrypted local audit log (sanitized, zero secret/body leakage) | Local encrypted queue + central tamper-resistant corporate audit sink |

### 4.3 Target Monorepo Directory Structure

```text
PanoPockets/
├── README.md
├── .gitignore
├── pyproject.toml                       # Hardened Python 3.12 dependencies & entry points
├── docs/
│   ├── PLAN.md                          # This master blueprint
│   ├── ARCHITECTURE_DELIBERATION.md     # Full 2-round multi-model debate record
│   ├── OFFICE_INTEGRATION_GUIDE.md      # Week-1 IT checklist + step-by-step office swap-in
│   ├── CONTROL_PLANE_ADMIN_GUIDE.md     # TUF-Lite signing, key rotation, bundle ops
│   ├── SKILL_MD_REFERENCE.md            # Declarative skill manifest + Markdown spec
│   ├── A2UI_WORKFRONT_CATALOG.md        # Spectrum Workfront components & data contracts
│   └── SECURITY_AND_CONCURRENCY.md      # Threat model, zero-plaintext invariants, lane budgets
├── control_plane_bundle/                # Reference Admin-authored bundle (signed into releases)
│   ├── SOUL.md                          # Trusted assistant persona & behavioral policy
│   ├── HEARTBEAT.md                     # Deterministic proactive rule config + summary policy
│   ├── policy.yaml                      # Runtime mode, DLP rules, workspace bounds, offline lease
│   ├── deepagent.yaml                   # Remote Main DeepAgent endpoint contract & escalation caps
│   ├── automation_auth.yaml             # Delegated scopes, token lifetimes, host allowlists
│   ├── connectors.yaml                  # Pinned Work IQ MCP config, OData caps, Slack toggle (off)
│   └── skills/
│       ├── workfront_projects.md
│       ├── workfront_tasks.md
│       ├── workfront_issues.md
│       ├── workfront_approvals.md
│       └── workfront_notes.md
├── panopockets/
│   ├── __init__.py
│   ├── cli.py                           # User CLI (status, chat, sync, service install)
│   ├── common/
│   │   ├── models.py                    # Pydantic v2 domain models (Principal, Workfront, Intent, Taint)
│   │   ├── crypto.py                    # Ed25519/TUF-Lite verification, HKDF-SHA256, AES-256-GCM
│   │   ├── tls.py                       # truststore injection & NODE_EXTRA_CA_CERTS wiring
│   │   └── skill_parser.py              # Strict YAML capability manifest + Markdown body parser
│   ├── ports/                           # The 10 abstract Hexagonal Port Protocols
│   ├── control_plane/
│   │   ├── tuf_signer.py                # Dual-key root/targets/timestamp TUF-Lite publisher
│   │   ├── server.py                    # Local Control Plane HTTP server (with fault triggers)
│   │   └── cli.py                       # `panopockets-admin` sign/rotate/revoke/publish CLI
│   ├── daemon/
│   │   ├── app.py                       # FastAPI daemon, per-boot IPC auth, Host/Origin middleware
│   │   ├── lifecycle.py                 # Single-instance lock, sleep/wake observer, graceful shutdown
│   │   ├── bundle_manager.py            # TUF-Lite verifier, monotonic version guard, offline degrade
│   │   ├── storage/
│   │   │   ├── keystore.py              # OS Keychain / DPAPI 32-byte master key + HKDF subkeys
│   │   │   ├── user_vault.py            # Per-user partition lifecycle, sign-out wipe, exclusions
│   │   │   ├── encrypted_db.py          # SQLite WAL + single writer actor + AES-GCM blobs
│   │   │   ├── ephemeral_fts.py         # Async :memory: FTS5 hydrated on unlock & wiped on lock
│   │   │   └── encrypted_vfs.py         # Custom in-memory EncryptedMemoryBackend (/datasets, /memory)
│   │   ├── sync/
│   │   │   ├── workfront_models.py      # Normalized Workfront domain + custom org status adapter
│   │   │   ├── tiered_poller.py         # T1 60s delta + /count, T2 tombstone manifest, T3 sibling/hash
│   │   │   └── heartbeat.py             # Stage-1 deterministic rules + capped batched LLM summaries
│   │   ├── connectors/
│   │   │   ├── automation_auth.py       # Delegated token client
│   │   │   ├── workiq_proxy.py          # Python MCP Policy Proxy (OData path/$top/$select/RO caps)
│   │   │   └── file_broker.py           # Explicit workspace realpath broker + drag-drop untrusted store
│   │   ├── agent/
│   │   │   ├── capability_broker.py     # Provenance, taint tracking, DLP scrubber, tool policy
│   │   │   ├── action_authorizer.py     # Daemon-owned CSPRNG nonce + param-hash HITL intents
│   │   │   ├── runtime_copilot.py       # CopilotClient(mode="empty") bounded turn adapter
│   │   │   ├── runtime_gateway.py       # Option-A Legal fallback (corporate LLM gateway)
│   │   │   ├── runtime_sandbox.py       # Deterministic test/offline fake runtime
│   │   │   ├── graph_orchestrator.py    # Thin deterministic LangGraph outer state machine (Option C)
│   │   │   ├── deepagent_bridge.py      # 3-point escalation gate + detached Last-Event-ID streamer
│   │   │   └── a2ui_workfront.py        # Deterministic Workfront Spectrum A2UI surface builders
│   │   └── events/
│   │       └── sse_bus.py               # Bounded per-client SSE queues with sequence IDs & resume
│   └── sandbox/
│       ├── synthetic_data.py            # Realistic synthetic Workfront + M365 + workspace fixtures
│       ├── mock_workfront_api.py        # Workfront REST mock + fault/delete/revoke/429 endpoints
│       ├── mock_automation_auth.py      # Delegated user token broker mock
│       ├── mock_workiq_mcp.py           # Real stdio MCP server with synthetic M365 data + faults
│       ├── mock_deepagent_server.py     # LangGraph Agent Server mock + resumable runs + faults
│       └── run_sandbox.py               # One-command launcher (`panopockets-sandbox`)
├── ui/                                  # Locked React 19 + TypeScript + Vite + @a2ui/react app
│   ├── package.json
│   └── src/
│       ├── a2ui/                        # Internal A2UI wrapper + strict Zod Workfront catalog
│       │   ├── catalog.ts               # Version-pinned wrapper (`sendDataModel: false`, URL guards)
│       │   ├── WorkfrontSummaryBar.tsx
│       │   ├── WorkfrontProjectCard.tsx
│       │   ├── WorkfrontWorkList.tsx
│       │   ├── WorkfrontTimeline.tsx
│       │   ├── WorkfrontApprovalCard.tsx
│       │   ├── StatusBadge.tsx
│       │   ├── ConditionLight.tsx
│       │   ├── ActionApprovalCard.tsx
│       │   ├── EscalationConsentCard.tsx
│       │   ├── DeepAgentTraceCard.tsx
│       │   ├── DatasetDiffCard.tsx
│       │   └── WorkIQContextCard.tsx
│       ├── components/                  # Sign-In Gate, Thread Sidebar, Freshness Strip, Alerts Drawer
│       └── lib/                         # Authenticated IPC/fetch-SSE client, drag-drop attach
├── desktop/
│   ├── tray.py                          # Lightweight macOS Menu Bar / Windows System Tray app
│   └── service_templates/               # launchd plist, Windows Task Scheduler XML, systemd unit
├── scripts/
│   ├── spike_copilot_sdk.py             # Gate-0 Copilot SDK feasibility & leak verification script
│   └── dev_all.sh                       # Launches sandbox + control plane + daemon + UI together
└── tests/
    ├── unit/                            # Crypto, TUF-Lite, skill parser, Workfront diff, HITL intents
    ├── contract/                        # Reusable conformance suite (runs against mocks OR office!)
    ├── failure_sim/                     # Deletes, revocations, 429s, skew, rollbacks, crashes, taint
    └── security/
        └── test_forensic_canary.py      # Mandatory CI Gate: zero plaintext canary leaks on disk
```

---

## 5. Local Agent Runtime & Multi-Lane Concurrency Design

### 5.1 Resolving the Double-Loop Trap (Option C Default, Option B Alternative, Option A Fallback)

All three architects independently rejected wrapping `microsoft-copilot-sdk` as a fake LangChain `BaseChatModel` inside `create_deep_agent`, because `microsoft-copilot-sdk` is a stateful JSON-RPC agent runtime with its own session/tool loop.

**Adopted Default — Option C (Thin Deterministic LangGraph Shell + Bounded `CopilotClient(mode="empty")`):**
- **Outer Layer (Thin Deterministic LangGraph State Machine):** Runs in Python with encrypted checkpoints (`EncryptedCheckpointSaver`) and owns **all deterministic control flow**:
  1. Principal & `session_generation` validation.
  2. Deterministic intent fast-path (e.g., pure Workfront list/project dashboard queries can paint cached Spectrum A2UI surfaces in **<500ms** immediately, then stream Copilot narrative!).
  3. Provenance & taint tracking across all gathered context.
  4. Daemon-owned HITL `interrupt()` / `resume` gates (for escalation consent previews and mock action approvals).
  5. Deterministic Workfront Spectrum A2UI surface assembly.
  6. Detached Main DeepAgent escalation handoff and stream aggregation.
- **Inner Reasoning Worker (`CopilotClient(mode="empty")` behind `LocalAgentRuntime`):**
  - Invoked strictly for bounded reasoning turns with **zero ambient shell/file/MCP tools** (`mode="empty"`).
  - Exposed ONLY to our allowlisted Capability Broker tools: `query_workfront`, `vfs_ls`, `vfs_read`, `vfs_grep` (backed by `deepagents`'s `CompositeBackend` + `FilesystemPermission` as a **pure VFS library**, without its outer agent loop), `read_workspace_file`, `read_attachment`, `workiq_fetch`, `workiq_ask`, `select_a2ui_view`, `propose_action`, and `request_escalation`.
  - Copilot CLI session persistence is disabled or redirected to an ephemeral temp directory purged immediately after turn completion and verified by the Forensic Canary CI Gate.
- **1-Line Legal Fallback (Option A — `CorporateGatewayRuntime`):** If Enterprise Legal blocks M365/Workfront context from flowing into GitHub Copilot models, IT flips a single field (`local_runtime.provider: corporate_gateway`) in signed `policy.yaml`. The outer LangGraph shell, Capability Broker, A2UI builders, sync engine, and Work IQ proxy remain **100% unchanged**.
- **Alternative (Option B — Astra):** If you prefer dropping LangGraph locally in v1, `CopilotClient(mode="empty")` runs as the sole local turn loop while plain Python orchestrates sync, HITL, A2UI, and escalations outside the loop. Both Option B and Option C share the exact same `LocalAgentRuntime` port and Gate-0 spike.

### 5.2 Gate-0 Copilot SDK Feasibility Spike (Mandatory Before Phase 5)

A focused validation script (`scripts/spike_copilot_sdk.py`) must verify all 5 criteria on this Mac:
1. `CopilotClient(mode="empty")` exposes **zero** built-in shell, filesystem, or ambient MCP tools.
2. Custom application-registered tools execute deterministically with exact tool-call ID correlation and clean cancellation.
3. Local Copilot CLI session transcripts/caches can be disabled, isolated, or purged cleanly (zero canary strings left under `~/.copilot` or temp dirs).
4. Single tool-call round-trip latency and streaming responsiveness meet interactive targets (<2s overhead).
5. Quota/usage telemetry and graceful fallback to `SandboxFakeRuntime` when unauthenticated work cleanly.

### 5.3 Multi-Lane Concurrency Architecture (9 Isolated Execution Lanes)

A single `asyncio` loop with one shared semaphore is insufficient under load. PanoPockets enforces explicit **resource isolation across 9 lanes**:

| Lane | Isolation & Concurrency Strategy | Key Invariant |
|---|---|---|
| **1. Interactive Chat** | High-priority bounded async tasks; per-`thread_id` `asyncio.Lock` serializes turns within a thread while distinct threads run concurrently | Thread 1 waiting on Main DeepAgent never blocks Thread 2 answering a local Workfront question |
| **2. Workfront Sync** | Coalescing scheduler with single-flight per-dataset lock + global Workfront concurrency cap (`asyncio.Semaphore(1)` in v1, configurable by tenant cap) + `Retry-After` backoff | Zero application-level queue dependency with Interactive Chat; missed ticks coalesce after laptop sleep |
| **3. SQLite Writes** | Single dedicated serialized async writer actor (`asyncio.Queue`) running on a dedicated worker thread | Zero `database is locked` errors under concurrent sync + chat + audit |
| **4. SQLite Reads** | Bounded pool of read-only WAL connections (`?mode=ro`) + non-blocking `:memory:` FTS5 queries | Reads never block on writes |
| **5. Document Parsing & Crypto** | Bounded `ThreadPoolExecutor` / sandboxed subprocess for PDF/Office/CSV extraction + AES-GCM crypto | Heavy local attachments never stall the `asyncio` event loop |
| **6. GitHub Copilot Runtime** | Dedicated OS subprocess (`OS Process 2`) supervised with health-checks, turn timeouts, and cancellation propagation | Crash/hang restarts cleanly without killing daemon |
| **7. Microsoft Work IQ MCP** | Dedicated OS subprocess (`OS Process 3`) behind Python MCP Policy Proxy with bounded request queue & circuit breaker | Entra re-auth or MCP crash isolates cleanly; never freezes Workfront or chat |
| **8. Main DeepAgent Escalation** | Detached cancellable background tasks persisted by `run_id` + `Last-Event-ID` resume | Survives Wi-Fi blips, laptop sleep/wake, and UI reconnects |
| **9. UI SSE Streaming & Heartbeat** | Bounded per-client event queues (`maxsize=256`, drop/resync on slow consumer) + low-priority deterministic Heartbeat evaluator | Slow UI tab never backpressures daemon producers; single Uvicorn process prevents duplicate schedulers |

---

## 6. Encrypted User-Own Data Plane (Zero Plaintext Leaks)

Every byte of cached user data belongs strictly to the logged-in user and leaves **zero plaintext traces on the SSD**:

### 6.1 Key Hierarchy & Partition Layout
- **Partition Path:** `~/.panopockets/users/<opaque_principal_id>/`
  - Marked with `.metadata_never_index` (Spotlight exclusion) and `tmutil addexclusion` on macOS (Time Machine exclusion); verified outside iCloud-synced folders.
- **OS Keychain / Windows DPAPI Master Key:**
  - Store **ONLY a single 32-byte random master key** in the OS credential store (avoids Windows Credential Manager's 2,560-byte cap and simplifies macOS signed-bundle ACL binding).
  - Derive domain-separated 256-bit subkeys in memory via **`HKDF-SHA256`**:
    - `k_records` — dataset record blobs (`dataset_records`)
    - `k_diffs` — dataset change diffs & heartbeat alerts
    - `k_checkpoints` — LangGraph thread state & chat messages
    - `k_memory` — user `MEMORY.md` & daily logs
    - `k_audit` — local encrypted audit trail

### 6.2 Encrypted Storage + Ephemeral `:memory:` FTS5
- **Vanilla SQLite (WAL mode, `PRAGMA temp_store = MEMORY`, `PRAGMA secure_delete = ON`):**
  - All sensitive columns (`ciphertext`, `nonce`, `aad`) are encrypted with **AES-256-GCM** using authenticated associated data (`principal_id | table | record_id | schema_version`) to prevent cross-row/cross-user ciphertext swapping.
  - **Zero on-disk FTS5 tables** (eliminating plaintext leaks into `*_data`, `*_idx`, `*_docsize`, and `-wal` files).
  - **Encrypted Checkpoints:** Custom `EncryptedSqliteSaver` encrypts every serialized LangGraph checkpoint and write blob with `k_checkpoints` before hitting SQLite.
- **Ephemeral In-Memory Search (`:memory:` FTS5):**
  - On user sign-in/unlock, an asynchronous background hydration task decrypts the user's records into a private SQLite `:memory:` FTS5 connection (<100ms for typical user Workfront sets of 200–5,000 rows; bounded memory cap).
  - All `T1`/`T2`/`T3` sync upserts and `TOMBSTONE` purges update both encrypted disk SQLite and `:memory:` FTS5 atomically.
  - On sign-out or idle lock, the `:memory:` DB is closed immediately (zero disk persistence).
  - *Documented Escape Hatch:* Switch `StorageAdapter` to SQLCipher only if a user's active index exceeds ~200 MB.
- **Virtual In-Memory VFS (`EncryptedMemoryBackend`):**
  - Implements the `deepagents` backend interface for `/datasets/` and `/memory/` strictly in RAM from decrypted records — **zero materialized plaintext JSON/Markdown files on disk**.

### 6.3 Mandatory Forensic Canary CI Gate (`tests/security/test_forensic_canary.py`)
Every CI run plants unique synthetic canary markers (e.g., `PANOPOCKETS_CANARY_WF_9F2A`, `PANOPOCKETS_CANARY_WORKIQ_7C1E`, `PANOPOCKETS_CANARY_ATTACH_4B8D`) across Workfront sync records, diffs, Work IQ responses, chat turns, LangGraph checkpoints, memory writes, and attached files — runs a full interactive session + sign-out — and byte-scans:
- `~/.panopockets/` (including `.sqlite`, `-wal`, `-shm`)
- Copilot CLI state/session directories
- Temp directories (`TMPDIR`)
- Application logs and crash/trace files

**Acceptance Target: `0` plaintext canary hits across the entire filesystem. Any hit fails CI immediately.**

---

## 7. Polling-Only Workfront Sync Engine (No Event Subscriptions)

> **Enterprise Constraint Confirmed:** Adobe Workfront Event Subscriptions are **NOT enabled** in the target environment. All change detection runs via user-delegated polling behind `DatasetSyncProvider`.

### 7.1 Honest Freshness SLA
- **Creates & direct field updates:** Detected within **≤ 60 seconds** (while session is active & awake).
- **Hard deletes, unassignments, and permission revocations:** Detected within **≤ 5–15 minutes** (or **immediately** upon `/count` drop, app foreground/wake, or 403/404).
- **UI Transparency:** Every Workfront surface and the Freshness Strip display both *Last Verified Sync* and *Upstream Freshness* (never pretending an offline or throttled cache is live).

### 7.2 Three-Tier Polling Architecture

| Tier | Cadence & Trigger | User-Delegated Query Pattern | What It Catches |
|---|---|---|---|
| **T1 — Hot Delta** | Every **60s ± 15% jitter** (active awake session only; paused on lock/battery-saver) | `lastUpdateDate >= (server_cursor - 120s overlap)` with `fields=ID,lastUpdateDate,...`, `$$LIMIT=2000`, `$$FIRST` paging. Cursor advances ONLY from max *server* timestamp seen; deduped on `(ID, lastUpdateDate)`. | New records & updated parent objects (immune to client clock skew & same-second ties). |
| **T1b — Count Sentinel** | Paired with T1 | `/count` using the exact dataset scope filter. | If `server_count < local_count` (or mismatches expected delta), **immediately triggers T2** without waiting 5–15 min! |
| **T2 — Tombstone Manifest** | Every **5–15 min** (configurable; **every 60s if dataset ≤ 500 rows**), plus immediately on **app foreground/wake** or **T1b count drop** | Full paginated membership scan: `fields=ID,lastUpdateDate&ID_Sort=asc&$$LIMIT=2000`. | **Hard deletes, unassignments, and permission revocations:** any local ID missing from a *complete, verified* manifest emits an explicit **`TOMBSTONE` diff** and is purged from encrypted SQLite, `:memory:` FTS5, derived memory, and pending alerts. **Safety Invariant:** NEVER purge if *any* page fails, times out, or returns truncated/inconsistent results; on 403/404 for a specific object, purge that object immediately. |
| **T3 — Sibling Datasets & Projected Hash** | Per dataset dependency graph (Hot/Warm) | Model `projects`, `tasks`, `issues`, `approvals`, and `notes` as **first-class sibling datasets** with independent cursors, plus compute SHA-256 over the *projected* field set (including custom-form `DE:` parameters & child refs like `assignments:ID`, `lastNoteID`). | Child object or custom-form edits that do not reliably bump parent `PROJ.lastUpdateDate`. `lastUpdateDate` is an optimization hint; the **projected content hash** is ground truth for diff emission. |
| **Daily Reconcile** | Once every 24 hours (randomized window) | Full authoritative snapshot verification | Eliminates long-tail drift or silent filter/schema changes. |

### 7.3 Workfront API Realities & Fleet Scale Escape Hatch
- **Dynamic Custom Statuses:** Workfront orgs/groups define custom status codes and colors; hardcoding `CUR`/`INP`/`CPL` breaks in production. The `WorkfrontMetadataAdapter` fetches and caches tenant/group status definitions (`status` → `{ label, equatesWith, colorToken }`) and normalizes them into our Workfront domain model.
- **Concurrency & Throttling:** Global per-daemon Workfront concurrency budget (`asyncio.Semaphore(1)` default), honoring `Retry-After` headers with exponential backoff on `429`/`503`, and coalescing missed ticks on laptop wake-from-sleep (preventing 9:00 AM thundering herds).
- **>100-User Fleet Escape Hatch (Documented for Office Rollout):** At 1,000 users × 20 datasets, individual laptop polling generates ~28.8M requests/day. Without changing client business logic, pointing `DatasetSyncProvider` in signed `connectors.yaml` at an optional **Central Change-Detector Service** (which polls tenant-wide `ID,objCode,projectID,lastUpdateDate` once per minute and publishes *dirty IDs only*) reduces tenant API load ~1,000× while laptops still fetch actual record payloads via `ID_Mod=in` **strictly under their own delegated user tokens**.

### 7.4 Declarative `skills/*.md` & Stage-1 Deterministic `HEARTBEAT.md`
- **`skills/*.md` Format:** Split cleanly into (a) strict **YAML frontmatter capability manifest** (`dataset_id`, `schema_version`, `domain: workfront`, `entity_type`, `sync_tier`, `dependencies`, `endpoint`, `fields`, `custom_de_fields`, `projected_hash_fields`, `poll_interval_seconds`, `max_offline_age_hours`, `allowed_hosts`, `classification`) and (b) **Markdown instructions** for reasoning/narrative context only (Markdown body can *never* grant hosts, scopes, or permissions).
- **Stage-1 Deterministic `HEARTBEAT.md`:** Evaluates structured diffs (`NEW_OVERDUE`, `CONDITION_TURNED_AT_RISK_OR_IN_TROUBLE`, `NEW_APPROVAL_ASSIGNED`, `DUE_DATE_SLIPPED`, `TOMBSTONE_REVOKED`) in pure Python first — zero LLM tokens burned per sync tick! Deduplicates alerts by `(dataset_revision, entity_id, rule_id)` and only batches eligible alert digests into a capped daily Copilot summarization budget.

---

## 8. Microsoft Work IQ MCP, Local Files Broker & Remote Main DeepAgent Escalation

### 8.1 Pinned Microsoft Work IQ MCP Behind Python Policy Proxy
- **Runtime `npx -y @microsoft/workiq mcp` is BANNED.** The daemon launches a pinned, hash-verified `@microsoft/workiq` package (digest listed in TUF-Lite `manifest.json`) using an approved Node runtime with `NODE_EXTRA_CA_CERTS` configured.
- **Python MCP Policy Proxy (`connectors/workiq_proxy.py`):** Sits between the agent and Work IQ MCP:
  1. **Tool Allowlist (Read-Only v1):** Exposes `fetch`, `get_schema`, and bounded `ask`; blocks `create_entity`, `update_entity`, `do_action`, and unsafe `call_function` invocations at the proxy layer.
  2. **OData & Volume Caps:** Inspects resource paths, enforces allowlisted entity collections, caps `$top` (e.g. `≤ 25`) and `$select` fields, and truncates oversized bodies before entering context.
  3. **Error-in-200 & Conditional Access Detection:** Parses semantic error payloads embedded in successful MCP transport responses; surfaces clean interactive Entra re-authentication prompts (never infinite silent retry loops).
  4. **Taint Tagging:** Every Work IQ response is stamped `source=M365_WORKIQ`, `trusted=False` (external inbound content).

### 8.2 Explicit Local Files Broker (Zero Ambient Home Mounts)
Per unanimous 3–0 review, ambient `~/Documents`, `~/Desktop`, and `~/Downloads` mounts are **dropped** (avoiding macOS TCC/EDR blocks and `~/Downloads` prompt-injection dropbox):
- **Mode A — Explicit User-Selected Workspace Folder:** One user-chosen folder (default `~/PanoPockets Workspace/`, picked via native file picker / security-scoped bookmark on macOS), **read-only by default**, enforced via `os.path.realpath()` containment (defeating symlink/hardlink/APFS case-folding escapes), max file size cap (e.g., 10 MB), and explicit secret-pattern exclusion.
- **Mode B — Per-Turn Drag-and-Drop / File Attach:** User attaches specific files directly into a chat turn; parsed in a sandboxed worker lane and stored ephemerally encrypted per thread.
- **Provenance:** All local file excerpts carry `source=LOCAL_FILE`, `trusted=False` so a malicious document can never silently exfiltrate Workfront/Work IQ data.

### 8.3 Mandatory 3-Point Main DeepAgent Escalation Privacy Contract

When a complex request requires the remote **Main LangGraph DeepAgent**, execution is strictly gated by a 3-point contract:

1. **Daemon-Built Minimal & Redacted Context Envelope:**
   - The local LLM only *nominates* entity IDs / file references and a goal summary.
   - The **daemon** deterministically assembles the outgoing JSON envelope with a hard size cap (**≤ 16 KB**), deterministic secret/credential & PII redaction, MIP/sensitivity classification check (**block `Confidential+`** by policy — user consent cannot override DLP!), and no full email bodies by default.
2. **Daemon-Rendered Preview Consent Card (`EscalationConsentCard`):**
   - Rendered deterministically by the daemon (never model-authored prose) showing: destination (`Main DeepAgent`), exact source list (Workfront IDs, Work IQ refs, filenames), byte counts, sensitivity tags, and exact outgoing redacted excerpts.
   - Bound to `sha256(canonical_payload) + csprng_nonce + expires_at + principal_id`.
   - Any **tainted turn** (ingested email/Teams/Workfront comment/attached file) **always** requires fresh explicit approval.
3. **Attributed & Detached Resumable Execution (`deepagent_bridge.py`):**
   - Revalidates authorization immediately before sending.
   - Calls Remote Main DeepAgent **as-is** using Main DeepAgent's own auth/models/setup (zero Copilot tokens forwarded), attaching a signed caller-attribution claim `(issuer, tenant_id, subject_oid)` and `payload_sha256`.
   - Executes as a **detached resumable background run** (`thread_id`, `run_id`, `Last-Event-ID` sequence cursor) so streams survive sleep/wake and UI refreshes.
   - Records a minimal sanitized audit receipt locally and (in office prod) centrally. *(Office gate: requires written retention/no-training/thread-isolation commitment from Main DeepAgent owners before escalating real M365 data.)*

---

## 9. Generative UI via A2UI & Adobe Workfront Spectrum Catalog

### 9.1 Security & Architecture Rules for A2UI
- **Wrapped Single Protocol Version:** Pin one A2UI protocol generation behind our own internal catalog adapter (`ui/src/a2ui/catalog.ts`) wrapping `@a2ui/react` (`0.17.1`) + `@a2ui/web_core` (`0.18.0`), verified by a lock compatibility test.
- **Deterministic Business Facts (<5ms First Paint):** Deterministic Python builders (`daemon/agent/a2ui_workfront.py`) populate 100% of Workfront fields (`status`, `condition`, `percentComplete`, `plannedCompletionDate`, `projectedCompletionDate`, `plannedHours`, `actualHours`, `owner`, `refNumber`) directly from the local encrypted cache into the A2UI data model. The LLM supplies narrative explanation and approved layout selection only — **never raw status codes or financial/date calculations**.
- **Hardened A2UI Surface Sandbox:**
  - **`sendDataModel` disabled by default** (prevents accidental exfiltration of full surface data back to the LLM on button clicks; explicit allowlist per action only).
  - **Zero arbitrary remote `Image` URLs** (blocks GET-based prompt-injection exfiltration pixels; local Spectrum icons/avatars only).
  - **Strict link origin allowlist** (only approved Workfront tenant & SharePoint hostnames).
  - **Zero unrestricted remote A2UI pass-through** (even A2UI payloads from Main DeepAgent are re-validated against our strict Zod catalog, URL allowlist, and component depth/count limits).
- **Mandatory Modern Web Standards & Accessibility:** Before writing any `ui/` HTML/CSS/client JS, execute the `modern-web-guidance` skill (`npx -y modern-web-guidance@latest search` & `retrieve`) for modern tables, dialogs/popovers, dark/light themes, keyboard navigation, text equivalents for every Condition Status Light (never color-only!), and screen-reader-accessible dense Workfront tables.

### 9.2 Adobe Workfront / Spectrum A2UI Component Catalog

| Component | Adobe Workfront Visual & Functional Spec |
|---|---|
| `WorkfrontSummaryBar` | Top My Work / Home KPI strip: My Active Tasks, Overdue, At Risk / In Trouble Projects, Pending Approvals, Planned vs. Actual Hours — click-to-filter actions. |
| `WorkfrontProjectCard` | Portfolio → Program breadcrumb, `Ref #`, Owner avatar/name, Spectrum **`ConditionLight`** (`On Target` green / `At Risk` amber / `In Trouble` red + explicit text label), dynamic org **`StatusBadge`** (subtle pill mapped via `WorkfrontMetadataAdapter`), `% Complete` progress meter, Planned vs. Projected variance badge. |
| `WorkfrontWorkList` | High-density sortable/filterable Workfront table (virtualized for large lists) supporting Tasks, Issues, and Projects with inline `ConditionLight`, `StatusBadge`, Priority pill, Due Date variance indicator, Assignee, and row inspection drawer. |
| `WorkfrontTimeline` | Deterministic Gantt/milestone bar chart comparing Planned vs. Projected date spans, today marker, and critical-path overdue callouts. |
| `WorkfrontApprovalCard` | Pending approval summary showing target object, approver role, decision deadline, requester, and review details (read-only info in v1; mock HITL approval action tested via `ActionApprovalCard`). |
| `StatusBadge` / `ConditionLight` | Atomic Spectrum primitives backed exclusively by normalized Workfront metadata (color + icon + accessible text label). |
| `ActionApprovalCard` | **Daemon-authored trusted card** displaying immutable `ActionIntent` fields, exact canonical parameters, target revision, expiry countdown, and nonce-bound Approve/Reject controls. |
| `EscalationConsentCard` | **Daemon-authored trusted preview card** for the 3-point Main DeepAgent privacy contract (destination, sources, byte count, classification badges, expandable exact redacted payload). |
| `DeepAgentTraceCard` | Live resumable progress card for Remote Main DeepAgent escalations showing run ID, subagent step timeline, evidence citations, cancel button, and reconnect status (never raw hidden prompts). |
| `DatasetDiffCard` | Compact delta timeline displaying T1/T2/T3 sync changes (`CREATED`, `UPDATED`, `TOMBSTONE`) and freshness timestamps. |
| `WorkIQContextCard` | Cited M365 context summary (Outlook email/event, Teams thread, SharePoint doc) clearly badged with source provenance and untrusted-content indicator. |

---

## 10. Executable Contract & Failure-Simulation Sandbox

To ensure personal-Mac verification translates cleanly to the office laptop, `panopockets/sandbox/` is **not** a happy-path demo — it is an **executable contract & chaos simulator** using 100% synthetic data:

### Synthetic Persona & Dataset Fixtures
- Two synthetic corporate users (`alex.rivera@acme-synth.example`, `priya.nair@acme-synth.example`) with distinct opaque `(issuer, tenant, oid)` principals to test multi-user vault isolation & account switching.
- Realistic Workfront dataset: Portfolios, Programs, 12+ Projects (with `On Target` / `At Risk` / `In Trouble` conditions and custom org status codes like `CUR`, `AWF`, `REV`, `ONH`, `CPL`), 40+ Tasks (including overdue & multi-page >2,000-row pagination test mode), Issues, Pending Approvals, and Notes/Comments, plus custom `DE:` form fields.
- Synthetic Work IQ MCP data (emails, calendar invites, Teams threads, SharePoint summaries — including a planted **indirect prompt-injection email** attempting to exfiltrate local workspace secrets via escalation!).
- Synthetic `~/PanoPockets Workspace/` documents (project brief, budget notes, plus symlink-escape test fixtures).

### Built-In Chaos / Failure-Injection Endpoints (`mock_*`)
Every mock server exposes admin control endpoints exercised by automated `tests/failure_sim/`:
1. **Workfront Hard Delete (`DELETE`):** Removes a task silently without bumping any remaining `lastUpdateDate` → verifies T1b `/count` drop + T2 Tombstone Manifest purges local SQLite + `:memory:` FTS5.
2. **Workfront Permission Revocation & Unassignment:** Removes user's access silently (plus 403 on direct fetch) → verifies immediate local purge.
3. **Child-Only & Custom-Form (`DE:`) Edit:** Updates a Note/Approval or `DE:riskReason` without bumping parent `PROJ.lastUpdateDate` → verifies T3 sibling sync + projected content hash detection.
4. **Pagination Boundary & Partial Failure:** >2,000 objects across pages + injected HTTP 500 on Page 2 → verifies **zero false tombstones** when a manifest scan is incomplete!
5. **Workfront `429` Storm & Clock Skew:** Returns `429` with `Retry-After` and skewed timestamps / same-millisecond ties → verifies backoff and zero missed/duplicated diffs.
6. **TUF-Lite Tamper, Rollback & Expiry:** Serves modified file, downgraded `bundle_version`, revoked key, or expired `timestamp.json` → verifies rejection and clean offline read-only degrade.
7. **Copilot Throttling & MCP Crash:** Injects Copilot rate-limit / Work IQ subprocess crash / error-in-200 / Entra re-auth challenge → verifies circuit breaker, auto-restart, and non-blocking isolation of Workfront & chat.
8. **Stale / Tampered HITL Approval Card & Tainted Escalation:** Submits mutated params, expired nonce, replayed nonce, or prompt-injected auto-escalation → verifies deterministic rejection.
9. **Sleep/Wake Burst & Account Switch Mid-Flight:** Triggers simultaneous queued sync + account switch → verifies `session_generation` drops stale results cleanly with zero cross-user contamination.
10. **Mid-Stream Main DeepAgent Disconnect:** Drops SSE midway through a remote escalation → verifies `Last-Event-ID` resume without duplicate execution.

---

## 11. Phased Implementation Roadmap (Phase 0 – Phase 9)

### Performance & Reliability Budgets (Target Acceptance Criteria)

| Metric | Target |
|---|---:|
| Cached Workfront A2UI surface first paint | **< 500 ms** |
| Local UI action acknowledgement | **< 150 ms** |
| Ephemeral `:memory:` FTS5 hydration on unlock (200–5,000 rows) | **< 1,000 ms** |
| Healthy awake T1 hot polling cadence | **60s ± 15% jitter** |
| Interactive chat blocked by background sync | **0 ms** (independent lanes) |
| Plaintext synthetic canary hits on disk (CI Gate) | **0** |
| Duplicate mutations after retry / replay | **0** |
| Cross-user cache contamination on account switch | **0** |
| Unapproved agent-accessible tools in `CopilotClient(mode="empty")` | **0** |

---

### Phase 0 — Gate-0 Feasibility Spike & Toolchain Bootstrap (Day 1)
- **Deliverables:**
  - Recreate clean hardened `pyproject.toml`, `.venv` via `uv`, and `ui/package.json` (verifying `@a2ui/react` + `@a2ui/web_core` version compatibility & Vite build).
  - Run `scripts/spike_copilot_sdk.py` verifying `CopilotClient(mode="empty")` isolation (0 built-in tools), tool-call correlation, latency, cancellation, and session transcript cleanup for the locked **Option C** architecture.
- **Exit Gate:** Spike passes all 5 checks (or documents exact runtime findings before Phase 5).

### Phase 1 — Domain Models, 10 Hexagonal Ports & TUF-Lite Control Plane
- **Deliverables:**
  - `panopockets/common/{models.py,crypto.py,tls.py,skill_parser.py}` (including `truststore` setup & strict YAML+Markdown `skill.md` parser).
  - All 10 abstract `Protocol` interfaces in `panopockets/ports/`.
  - `panopockets/control_plane/{tuf_signer.py,server.py,cli.py}` implementing dual-key TUF-Lite signing, monotonic `bundle_version`, `issued_at`/`expires_at`, and key rotation/revocation.
  - Hardened `control_plane_bundle/` (`SOUL.md`, `HEARTBEAT.md`, `policy.yaml`, `deepagent.yaml`, `automation_auth.yaml`, `connectors.yaml`, and 5 Workfront sibling skills: `workfront_{projects,tasks,issues,approvals,notes}.md`).
- **Exit Gate:** Unit tests verify TUF-Lite signature validation, rollback rejection, expiry degrade, key rotation, and extra/tampered file rejection.

### Phase 2 — Encrypted User-Own Data Plane & Ephemeral `:memory:` FTS5
- **Deliverables:**
  - `daemon/storage/{keystore.py,user_vault.py,encrypted_db.py,ephemeral_fts.py,encrypted_vfs.py}`.
  - Per-user opaque principal partition (`HMAC-SHA256`), 32-byte Keychain master key + `HKDF-SHA256` subkeys, SQLite WAL + single serialized async writer + `?mode=ro` readers + `temp_store=MEMORY`.
  - AES-256-GCM encrypted records, diffs, checkpoints, memory, and audit rows.
  - Async `:memory:` FTS5 hydration + live upsert/tombstone sync + instant wipe on sign-out.
  - `EncryptedMemoryBackend` serving `/datasets/` and `/memory/` strictly in RAM.
- **Exit Gate:** Multi-user isolation tests + early Forensic Canary disk scan pass with `0` plaintext hits.

### Phase 3 — Executable Contract & Failure-Simulation Sandbox
- **Deliverables:**
  - `panopockets/sandbox/{synthetic_data.py,mock_workfront_api.py,mock_automation_auth.py,mock_workiq_mcp.py,mock_deepagent_server.py,run_sandbox.py}`.
  - Full chaos/fault-injection controls for all 10 failure scenarios in Section 10.
- **Exit Gate:** `panopockets-sandbox` boots cleanly in one command; contract probes confirm all mock endpoints & chaos triggers work.

### Phase 4 — Tiered Polling Workfront Sync Engine & Deterministic Heartbeat
- **Deliverables:**
  - `daemon/sync/{workfront_models.py,tiered_poller.py,heartbeat.py}`.
  - Dynamic org custom status metadata normalizer.
  - T1 60s delta + overlap + `/count` drop trigger, T2 paginated `ID_Sort=asc` Tombstone Manifest (with strict incomplete-page safety invariant), T3 sibling datasets + projected content hashes, single global Workfront concurrency cap, `429 Retry-After` backoff, sleep/wake coalescing.
  - Stage-1 deterministic `HEARTBEAT.md` rule evaluator + alert deduplication + daily LLM summary cap.
- **Exit Gate:** Automated failure tests prove hard deletes, unassignments, permission revocations, child-only edits, 2,000-row pagination, incomplete-page safety, and 429 storms all behave cleanly.

### Phase 5 — Capability Broker, Local Runtime, Work IQ Proxy, File Broker & Escalation Bridge
- **Deliverables:**
  - `daemon/agent/capability_broker.py` (provenance, taint tracking, DLP secret/PII redaction, classification gate).
  - `daemon/agent/action_authorizer.py` (daemon-authored immutable `ActionIntent`, CSPRNG nonce, canonical param hash, expiry, single-use replay protection).
  - `daemon/connectors/{automation_auth.py,workiq_proxy.py,file_broker.py}` (pinned Work IQ behind Python MCP Policy Proxy with OData/$top/$select/RO caps; symlink-safe `~/PanoPockets Workspace/` + drag-drop untrusted attachments).
  - `daemon/agent/{runtime_copilot.py,runtime_gateway.py,runtime_sandbox.py,graph_orchestrator.py}` (Option C deterministic LangGraph shell + `CopilotClient(mode="empty")` + Option A Legal fallback + deterministic test runtime).
  - `daemon/agent/deepagent_bridge.py` (3-point escalation privacy gate + detached `Last-Event-ID` resumable stream).
  - `daemon/agent/a2ui_workfront.py` (deterministic Workfront Spectrum A2UI builders).
- **Exit Gate:** End-to-end Python integration test runs the **Vertical Slice** (overdue Workfront task changes → T1 sync detects → deterministic Heartbeat alert → user queries Workfront + Work IQ + attaches local file → deterministic Workfront A2UI renders → tainted escalation triggers preview consent card → user approves nonce-bound card → detached Main DeepAgent streams trace and answer).

### Phase 6 — Locked Local Daemon API & Authenticated IPC
- **Deliverables:**
  - `daemon/{app.py,lifecycle.py,bundle_manager.py}` + `daemon/events/sse_bus.py`.
  - Per-boot 256-bit IPC bearer token + strict `Host`/`Origin` middleware (and UDS socket option), zero tokens in SSE URLs, single-instance lockfile, zero end-user configuration endpoints, graceful sign-out wipe.
- **Exit Gate:** Security tests verify foreign `Origin`/DNS-rebinding rejection, missing/invalid IPC token rejection, SSE `Last-Event-ID` replay, and account-switch generation invalidation.

### Phase 7 — Locked Workfront Spectrum A2UI Frontend (`ui/`)
- **Mandatory Prerequisite:** Run `npx -y modern-web-guidance@latest search` & `retrieve` before writing UI code.
- **Deliverables:**
  - React 19 + TypeScript + Vite locked UI using `@a2ui/react` + `@a2ui/web_core` behind our internal catalog adapter (`sendDataModel: false`, blocked remote `Image` URLs, allowlisted links).
  - Full Adobe Workfront Spectrum component catalog (`WorkfrontSummaryBar`, `WorkfrontProjectCard`, `WorkfrontWorkList`, `WorkfrontTimeline`, `WorkfrontApprovalCard`, `StatusBadge`, `ConditionLight`) + `ActionApprovalCard`, `EscalationConsentCard`, `DeepAgentTraceCard`, `DatasetDiffCard`, `WorkIQContextCard`.
  - Sign-In Gate (showing all 4 bound auth statuses), Multi-Thread Chat + Generative A2UI Canvas, Live 1-Min Freshness Strip, Proactive Alerts Drawer, Explicit Workspace Picker & Per-Turn Drag-Drop Attach — **strictly zero end-user settings/config screens**.
- **Exit Gate:** `npm run build` succeeds cleanly with zero TypeScript errors; keyboard/a11y checks pass; live UI renders Workfront components identically to Adobe Spectrum conventions.

### Phase 8 — Desktop Menu Bar / Tray, CLI & Always-On OS Service Installers
- **Deliverables:**
  - `desktop/tray.py` (Menu Bar / System Tray showing live daemon status, sync freshness, unread alerts, open UI, lock/sign-out).
  - `panopockets/cli.py` (`panopockets status`, `chat`, `sync`, `service install/uninstall`).
  - `desktop/service_templates/` (`launchd` `.plist`, Windows Task Scheduler XML, Linux `systemd` user unit) + `scripts/dev_all.sh`.
- **Exit Gate:** One-command `dev_all.sh` starts the entire stack cleanly; tray reflects live status and triggers clean lock/sign-out.

### Phase 9 — Full Conformance Suite, Forensic Canary CI Gate & Office Integration Docs
- **Deliverables:**
  - Full `tests/contract/` conformance suite (designed to run unchanged against office endpoints on Day 1 of migration!).
  - Full `tests/failure_sim/` chaos suite covering all 10 failure scenarios.
  - Mandatory `tests/security/test_forensic_canary.py` proving `0` plaintext canary leaks across SQLite, WAL, temp, Copilot CLI state, and logs.
  - Exhaustive Office Laptop Documentation Suite:
    - `docs/OFFICE_INTEGRATION_GUIDE.md`
    - `docs/CONTROL_PLANE_ADMIN_GUIDE.md`
    - `docs/SKILL_MD_REFERENCE.md`
    - `docs/A2UI_WORKFRONT_CATALOG.md`
    - `docs/SECURITY_AND_CONCURRENCY.md`
- **Exit Gate:** 100% test suite green, Forensic Canary CI Gate passes with `0` hits, and complete office migration documentation verified against every adapter contract.

---

## 12. Office Laptop Migration & Week-1 Enterprise Readiness Gate

**Golden Migration Rule:** **NEVER** migrate personal machine caches, SQLite databases, encryption keys, OAuth tokens, or user memory onto the office laptop. Deploy fresh signed artifacts and re-authenticate cleanly against corporate identity providers.

### Week-1 Enterprise Readiness Checklist (Resolve Before Office Rollout)
Any `"No"` below selects a pre-built architectural adapter switch documented in `docs/OFFICE_INTEGRATION_GUIDE.md`:

| # | Gate Item | Owner | If Blocked / Fallback |
|---|---|---|---|
| 1 | **GitHub Copilot CLI / SDK Org Policy & EMU:** Confirmed enabled for target enterprise org & Enterprise Managed Users | GitHub / Platform Admin | Switch `local_runtime.provider` to `corporate_gateway` (Option A) |
| 2 | **Legal / Privacy / DPA Sign-Off (M365 + Workfront → GitHub Copilot):** Written approval for non-code corporate context flowing to Copilot models | Enterprise Legal & InfoSec | Flip 1-line `policy.yaml` switch to `CorporateGatewayRuntime` (Azure OpenAI / approved internal gateway) |
| 3 | **Microsoft Work IQ Entra Tenant Admin Consent & M365 Copilot Licensing:** Verified for pilot users & read-only governance policy enabled in M365 Admin Center | M365 Tenant Admin | Disable Work IQ connector in signed `connectors.yaml`; run Workfront + Local Workspace + Main DeepAgent cleanly |
| 4 | **Adobe Workfront API Auth & Tenant Concurrency Cap:** Confirmed OAuth/Automation Auth delegated token model, custom org statuses, and concurrent request limit | Workfront Admin / Adobe | Tune T1/T2 cadence in `skills/*.md`; enable Central Change-Detector for >100 users |
| 5 | **Main DeepAgent Integration & Retention Contract:** Agreed caller-attribution header/claim, envelope schema, resumable run API, and written retention/no-training/thread-isolation commitment | Main DeepAgent Team | Keep M365/local-file escalation blocked by DLP policy until signed off; allow Workfront-only or mock escalation |
| 6 | **Corporate TLS Proxy & CA Certificates (Zscaler / Netskope):** Root CA verified in OS trust store (`truststore`) + `NODE_EXTRA_CA_CERTS` + Copilot CLI proxy settings | Network Security / IT | Document exact CA bundle path & proxy env vars in MDM config profile |
| 7 | **Endpoint Packaging, MDM, PPPC & EDR Allowlisting:** Signed/notarized app bundle, MDM-delivered bootstrap TUF root & Control Plane URL, EDR clearance for daemon + vendored Node/Work IQ + Copilot CLI | Endpoint Engineering / SecOps | Pilot via IT-approved developer signing certificate until production notarization completes |
