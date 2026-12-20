# PanoPockets

**Enterprise-controlled, always-on personal AI assistant ("Corporate OpenClaw / Clawdbot")** that lives on an employee's computer while the machine is on, keeps the user's own datasets continuously fresh via polling, renders rich generative **A2UI** surfaces with **Adobe Workfront / Adobe Spectrum** visual parity, connects to **Microsoft Work IQ MCP** and explicit local workspace files, executes local turns using the user's **GitHub Copilot login** (or corporate LLM gateway fallback), and escalates complex work to the enterprise's existing opaque **Remote Main LangGraph DeepAgent** under DeepAgent's own authentication and setup.

> **Current Status:** **Hardened v1 Sandbox PoC Implemented (2026-12-20).** All core subsystems—TUF-Lite signed Control Plane, zero-plaintext AES-256-GCM per-user vault + `:memory:` FTS5, polling-only Workfront sync & `HEARTBEAT.md` alerts, Option-C LangGraph orchestrator, Work IQ stdio policy proxy, 3-point Remote Main DeepAgent escalation consent gate, locked React + Spectrum A2UI frontend, desktop tray companion, OS service templates, and executable contract/failure-simulation sandbox—are implemented and verified against 100% synthetic data. Live corporate tenant integration (real Workfront, Entra/Work IQ, GitHub Copilot EMU, and corporate Main DeepAgent endpoints) is documented for office onboarding in [`docs/OFFICE_INTEGRATION_GUIDE.md`](docs/OFFICE_INTEGRATION_GUIDE.md).

---

## Documentation Index

| Document | Purpose |
| :--- | :--- |
| **[`docs/PLAN.md`](docs/PLAN.md)** | **Master Architecture & Implementation Blueprint** — complete requirements matrix, threat model, TUF-Lite control plane, 10 hexagonal adapter ports, local runtime & concurrency design, zero-plaintext encrypted storage + `:memory:` FTS5, polling-only Workfront sync (no Event Subscriptions), Work IQ MCP proxy, 3-point Main DeepAgent escalation privacy gate, deterministic Workfront Spectrum A2UI catalog, failure-simulating sandbox, and Phase 0–9 roadmap. |
| **[`docs/ARCHITECTURE_DELIBERATION.md`](docs/ARCHITECTURE_DELIBERATION.md)** | **Multi-Model Discussion Room Record** — full 2-round critique and consensus across Gemini Carbon (High), Claude Opus 5.5 (High), and OpenAI Astra 6.3 (High). |
| **[`docs/OFFICE_INTEGRATION_GUIDE.md`](docs/OFFICE_INTEGRATION_GUIDE.md)** | **Office Laptop Migration & Onboarding Runbook** — swapping sandbox adapters for live enterprise SSO, Workfront, Work IQ MCP, GitHub Copilot / corporate LLM gateway, corporate CA/proxy, and Remote Main DeepAgent. |
| **[`docs/CONTROL_PLANE_ADMIN_GUIDE.md`](docs/CONTROL_PLANE_ADMIN_GUIDE.md)** | **TUF-Lite Admin Operations** — root/targets/snapshot/timestamp key lifecycle, signed bundle publishing, key rotation, and offline lease/degrade handling. |
| **[`docs/SECURITY_AND_CONCURRENCY.md`](docs/SECURITY_AND_CONCURRENCY.md)** | **Security Invariants & Concurrency Lanes** — per-user vault isolation, session generation fencing, IPC authentication, taint tracking, HITL/escalation consent binding, and Forensic Canary gate. |
| **[`docs/A2UI_WORKFRONT_CATALOG.md`](docs/A2UI_WORKFRONT_CATALOG.md)** | **Locked Workfront Spectrum A2UI Catalog** — the 12 allowed components, strict Zod schemas, `sendDataModel: false`, zero remote images, and HTTPS link origin allowlisting. |
| **[`docs/SKILL_MD_REFERENCE.md`](docs/SKILL_MD_REFERENCE.md)** | **Signed `SKILL.md` Manifest Specification** — defining polled Workfront datasets, projections, and deterministic `HEARTBEAT.md` alert rules. |

---

## Core Architectural Principles

1. **One local agent loop, one capability broker, one authoritative enterprise boundary, deterministic rendering of business facts.**
2. **Locked central control with honest threat modeling:** End users have zero local configuration UI; signed TUF-Lite bundles prevent tampering and rollback, while real authorization, scopes, egress, and mutations are enforced server-side.
3. **Strict dual-auth split:** Local turns use the user's GitHub Copilot login behind a swappable `LocalAgentRuntime` port (with a 1-line Legal fallback to `CorporateGatewayRuntime`); escalations invoke the Remote Main DeepAgent *as-is* under Main DeepAgent's own credentials and models.
4. **100% user-owned, zero-plaintext-at-rest local vault:** Per-user partitioned vault bound to opaque `(issuer, tenant, subject)` principal IDs, AES-256-GCM encrypted SQLite blobs + checkpoints, ephemeral `:memory:` FTS5 hydrated on unlock and wiped on sign-out, verified by a **Forensic Canary CI Gate**.
5. **Polling-only Workfront freshness (Event Subscriptions NOT enabled):** Tiered 60s delta + `/count` drop trigger + paginated `ID,lastUpdateDate` Tombstone Manifest diff + sibling datasets + projected content hashes so hard deletes, unassignments, and permission revocations never leave "ghost records."
6. **Explicit local files only:** Ambient `~/Documents`, `~/Desktop`, and `~/Downloads` mounts are forbidden. Local file access is scoped strictly to one user-selected read-only workspace folder plus explicit per-turn drag-and-drop attachments (tagged untrusted).

---

## Local Development & Sandbox Quickstart

All local development runs strictly on loopback (`127.0.0.1`) with **100% synthetic data** (no real corporate credentials or live LLM calls required).

### Prerequisites
- Python 3.12+ virtualenv at `.venv/` (`uv sync` / `pip install -e ".[dev]"`)
- Node.js 20+ with UI dependencies installed (`npm --prefix ui ci`)

### One-Command Local Sandbox Stack

```bash
# Inspect startup plan without launching processes
bash scripts/dev_all.sh --dry-run

# Launch full synthetic stack (Sandbox + TUF-Lite Control Plane + Daemon + Vite UI)
# For completely isolated headless/test runs, point vault/runtime to temp dirs and use in-memory keystore:
PANOPOCKETS_KEYSTORE=memory \
PANOPOCKETS_VAULT_DIR=/tmp/panopockets-dev-vault \
PANOPOCKETS_RUNTIME_DIR=/tmp/panopockets-dev-runtime \
bash scripts/dev_all.sh
```

Useful launcher options:
- `--no-ui` — start only Sandbox, Control Plane, and Local Daemon (skip Vite dev server).
- `--with-tray` — also start `desktop/tray.py` (auto-selects macOS menu bar or headless status mode).
- Port overrides: `PANOPOCKETS_AUTH_PORT`, `PANOPOCKETS_WORKFRONT_PORT`, `PANOPOCKETS_DEEPAGENT_PORT`, `PANOPOCKETS_CP_PORT`, `PANOPOCKETS_DAEMON_PORT`, `PANOPOCKETS_UI_PORT`.

### Browser-to-Daemon Dev Proxy Contract (Sandbox Mode)
- `scripts/dev_all.sh` generates a per-boot 256-bit `PANOPOCKETS_IPC_TOKEN` strictly in process memory and exports `PANOPOCKETS_ENV=sandbox`, `PANOPOCKETS_DAEMON_URL`, `PANOPOCKETS_UI_URL`, and `PANOPOCKETS_ALLOWED_ORIGINS`.
- The Vite dev server (`ui/vite.config.ts`) proxies `/api/v1/*` to `PANOPOCKETS_DAEMON_URL` **only during `vite` dev (`command === 'serve'`) in `sandbox` mode**, injecting `Authorization: Bearer <token>` server-side only after verifying `Host`, `Sec-Fetch-Site: same-origin`, `X-PanoPockets-Client: browser`, strict `Origin` (required on `POST`), method allowlist (`GET`/`POST`), and absence of token query parameters.
- The IPC bearer token is never exposed to browser JS, `VITE_*` env vars, URLs, `localStorage`, or production builds (`vite build`).

### Running Tests & Checks

```bash
# Python lint + full unit/integration/security/forensic-canary test suite
./.venv/bin/ruff check panopockets desktop tests
./.venv/bin/pytest -q

# UI TypeScript typecheck, production bundle build, and Vitest suite
npm --prefix ui run build
npm --prefix ui test

# CLI & desktop tray status helpers (against a running daemon with PANOPOCKETS_IPC_TOKEN set)
./.venv/bin/python -m panopockets.cli status --json
./.venv/bin/python desktop/tray.py --once --json
```

---

## Known Sandbox PoC Scope & Limitations

- **Synthetic personas & fake local runtime by default:** Local dev defaults to `SandboxIdentityProvider` (`alex.rivera`, `priya.nair`), `SandboxFakeRuntime` fallback (when Copilot CLI/auth is absent), and `panopockets.sandbox.mock_workiq_mcp` stdio server.
- **Read-only live corporate connectors in v1:** Corporate mutations are disabled in v1 (`v1_live_mutations_enabled: false`); daemon-authored HITL `ActionApprovalCard` flows execute against sandbox mock actions only.
- **Native desktop packaging:** `desktop/tray.py` and `desktop/service_templates/` provide tray/menu-bar and launchd/systemd/Windows Task integration; native WebView token injection (`window.__PANOPOCKETS_IPC__`) is prepared in `ui/src/lib/ipc.ts` for production desktop wrapper packaging.
