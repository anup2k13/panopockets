# PanoPockets — Security Architecture & Multi-Lane Concurrency Spec

**Document Owner:** Security Engineering / Platform Architecture  
**Applies To:** Hardened v1 PoC & Enterprise Production Deployment  
**Companion Docs:** [`PLAN.md`](PLAN.md) · [`ARCHITECTURE_DELIBERATION.md`](ARCHITECTURE_DELIBERATION.md) · [`CONTROL_PLANE_ADMIN_GUIDE.md`](CONTROL_PLANE_ADMIN_GUIDE.md) · [`OFFICE_INTEGRATION_GUIDE.md`](OFFICE_INTEGRATION_GUIDE.md)

---

## 1. Honest 3-Tier Threat Model

PanoPockets rejects security theater and states clearly **what the client can guarantee** versus **what only enterprise servers can enforce**:

| Tier | Security Property | Enforced By | Achievable? |
|---:|---|---|---|
| **1** | Employees cannot edit skills, prompts, routes, hosts, or connectors in the app UI | Locked React UI + zero configuration endpoints on local daemon | **Yes** |
| **2** | Standard users & network attackers cannot inject unsigned, modified, extra, stale, or rolled-back config bundles | **TUF-Lite** signed Control Plane + MDM-pinned `root.json` + monotonic `bundle_version` + `expires_at` offline lease | **Yes** |
| **3** | A hostile local OS administrator (root/Admin with debugger access) cannot bypass corporate data access, scopes, or mutations | **Server-side enforcement** via Automation Auth delegated scopes, Workfront ACLs, Enterprise Policy Gateway, and Main DeepAgent auth | **Server-side ONLY** — client locking is deterrence & supply-chain integrity, *never* sole authorization |

### Explicit Trust Boundaries
- **Trusted:** MDM-pinned `root.json`, signed TUF-Lite bundle (`SOUL.md`, `HEARTBEAT.md`, `policy.yaml`, `skills/*.md`), daemon Python policy logic (`CapabilityBroker`, `ActionAuthorizer`, `workiq_proxy.py`, `file_broker.py`, `a2ui_workfront.py`), corporate server-side ACLs.
- **Untrusted / Tainted (`trusted=False`):** Outlook emails, Teams chats, SharePoint docs, Workfront comments/notes/free-text `DE:` fields, user-attached drag-and-drop files, local workspace file contents, and raw LLM output text.
- **Zero Ambient Home Mounts:** `~/Documents`, `~/Desktop`, and `~/Downloads` are explicitly **excluded** in v1 (eliminating TCC/EDR friction and `~/Downloads` prompt-injection dropbox risk).

---

## 2. Four-Identity Principal Binding & Account-Switch Isolation

PanoPockets integrates **four distinct authentication domains**. None may silently drift, cross-contaminate, or forward credentials across domains:

| # | Auth Domain | Bound Attributes | Critical Invariant |
|---:|---|---|---|
| **1** | **Corporate Automation Authorization Identity** | `(issuer, tenant_id, subject_oid)` | Authoritative corporate principal; mints short-lived delegated Workfront/Work IQ tokens server-side |
| **2** | **GitHub Copilot Identity** | `(github_login, enterprise_slug / EMU)` | Verified against Admin-approved org/enterprise policy; **forbids** silent fallback to ambient `GITHUB_TOKEN` / CLI env vars |
| **3** | **Microsoft Entra / Work IQ Delegated Identity** | `(entra_tenant_id, entra_oid)` | Must match corporate tenant & mapped corporate user principal |
| **4** | **Remote Main DeepAgent Execution Identity** | Main's own backend credentials + signed caller attribution `(issuer, tenant_id, subject_oid)` | **Zero** GitHub Copilot tokens are ever forwarded to Main DeepAgent |

### Opaque Principal Partitioning & `session_generation`
- **Vault Directory Key:**
  ```python
  opaque_principal_id = HMAC_SHA256(install_salt, f"{issuer}|{tenant_id}|{subject_oid}").hexdigest()[:24]
  ```
  *(Never unsalted `sha256(email)` — resists rainbow-table enumeration of employee addresses.)*
- **Monotonic `session_generation` Counter:** Every active session holds a strictly increasing integer `session_generation`. Every Workfront poll, Work IQ MCP call, local attachment parse, escalation stream, DB write, and SSE event is stamped with `(opaque_principal_id, session_generation)`. Stale async callbacks returning with an older generation are **dropped unconditionally**.

### Mandatory 5-Step Sign-Out / Account-Switch Teardown
1. **Increment `session_generation`** (immediately invalidates all in-flight tasks/writes from the prior session).
2. **Cancel all active tasks:** Workfront sync ticks, interactive chat turns, detached escalation listeners, and UI SSE streams.
3. **Terminate child subprocesses:** Shut down Copilot SDK (`OS Process 2`) and Work IQ MCP (`OS Process 3`) and purge ephemeral Copilot session dirs.
4. **Close & zero ephemeral state:** Close `:memory:` FTS5 connection, close SQLite handles, flush/close `EncryptedMemoryBackend`, and evict derived `HKDF` subkeys from RAM.
5. **Preserve strict per-user partition isolation:** Keep `~/.panopockets/users/<opaque_principal_id>/` completely isolated (optional full purge on lock/switch per `policy.yaml`).

---

## 3. Authenticated Local IPC (Zero Open Unauthenticated Ports)

| Mode | Transport | Authentication & Origin Defense |
|---|---|---|
| **Packaged / Production** | **Unix Domain Socket** (`~/.panopockets/run/daemon.sock`, perms `0600`) on macOS/Linux; **User-ACL Named Pipe** on Windows | Per-launch **256-bit CSPRNG IPC bearer token** passed via stdin/pipe — **never** CLI args, **never** disk plaintext |
| **Development (`vite dev`)** | Loopback-only (`127.0.0.1`) | Per-boot **256-bit CSPRNG token** via `HttpOnly; SameSite=Strict` cookie exchange or `Authorization: Bearer` header over `fetch` streaming (`@microsoft/fetch-event-source` or native `fetch`). **NEVER** put tokens in SSE query strings (`?token=...` banned!). Strict `Host` (`127.0.0.1:<port>`) and `Origin` allowlist checks block CSRF and DNS rebinding. |

`desktop/tray.py` obeys the exact same rules: rejects non-loopback URLs, accepts tokens only via `--token-stdin` or `PANOPOCKETS_IPC_TOKEN` env var (no `--token` CLI flag), and never prints or embeds tokens in opened browser URLs.

---

## 4. Prompt-Injection "Lethal Trifecta" & Capability Broker

Because PanoPockets combines **private data** (Workfront, M365, local workspace) + **untrusted external text** (emails, Teams, Workfront comments, attachments) + **outbound channels** (escalations, future mutations, links), **every single tool call routes through `CapabilityBroker`**:

1. **Provenance & Taint Tagging:** Every context chunk carries `{ source, resource_id, principal_id, classification, fetched_at, trusted }`. Inbound email/Teams/SharePoint (`M365_WORKIQ`), Workfront free-text comments/notes (`tainted_fields`), and local/attached files (`LOCAL_FILE`) are **always** `trusted=False`.
2. **Taint-Gated Egress:** If a conversation turn ingests *any* tainted chunk, outbound Main DeepAgent escalations and action proposals **always** require fresh explicit user confirmation via a daemon-rendered card (no cached session bypass, no auto-escalation).
3. **Daemon-Authored Nonce-Bound HITL (`ActionAuthorizer`):**
   - The LLM can call only `propose_action(action_type, canonical_params)` — never direct mutations and never authoring approval card text.
   - Daemon creates an immutable `ActionIntent`:
     `{ intent_id, csprng_nonce, principal_id, action_type, canonical_params, params_sha256, target_revision, expires_at }`.
   - Approval verifies `nonce`, `principal_id`, `params_sha256`, `expires_at`, and single-use consumption before executing idempotently (mock-only in v1!) and writing a sanitized audit receipt.
4. **Memory Poisoning Defense:** User `MEMORY.md` / preferences are strictly separated from Admin-signed `SOUL.md` / `policy.yaml`. Agent-written notes carry provenance tags and TTLs and can never grant permissions or modify policy.
5. **Pinned Work IQ MCP Policy Proxy (`connectors/workiq_proxy.py`):**
   - Runtime `npx -y @microsoft/workiq mcp` is **banned**. Uses pinned, hash-verified vendored build listed in TUF-Lite `manifest.json`.
   - Read-only allowlist (`fetch`, `get_schema`, bounded `ask`); blocks `create_entity`, `update_entity`, `do_action`, unsafe `call_function`.
   - Enforces OData collection allowlists, `$top <= 25`, `$select` caps, body truncation, and error-in-200 / Conditional Access detection.
6. **Explicit Local Files Broker (`connectors/file_broker.py`):**
   - One explicit user-selected workspace folder (default `~/PanoPockets Workspace/`, macOS security-scoped bookmark), read-only default, `os.path.realpath()` containment defeating symlink/hardlink/APFS case-folding escapes, 10 MB max file cap, secret-pattern exclusions.
   - Per-turn drag-and-drop files parsed in isolated worker lane, stored ephemerally encrypted per thread, tagged `source=LOCAL_FILE, trusted=False`.
7. **3-Point Main DeepAgent Escalation Privacy Contract (`deepagent_bridge.py`):**
   - **Point 1 (Daemon-Built Envelope):** Hard cap `<= 16 KB`, deterministic secret/credential & PII redaction, **block `Confidential+`** (un-overridable by user consent!), no full email bodies by default.
   - **Point 2 (Daemon-Rendered Consent Card):** `EscalationConsentCard` bound to `sha256(canonical_payload) + csprng_nonce + expires_at + principal_id`.
   - **Point 3 (Attributed Resumable Execution):** Main DeepAgent's own auth (zero Copilot tokens), signed caller-attribution claim, detached `run_id` + `Last-Event-ID` resume, sanitized audit receipt.
8. **Corporate TLS Without Verification Bypasses:** `truststore.inject_into_ssl()` for Python + `NODE_EXTRA_CA_CERTS` and corporate proxy env propagation for Node Work IQ and Copilot CLI (zero `verify=False` or `NODE_TLS_REJECT_UNAUTHORIZED=0`).

---

## 5. Zero-Plaintext Encrypted User Vault & Ephemeral `:memory:` FTS5

### 5.1 Partition Layout & OS Exclusions
- Path: `~/.panopockets/users/<opaque_principal_id>/`
- **Spotlight exclusion:** `.metadata_never_index` marker file inside partition root.
- **Time Machine exclusion:** `tmutil addexclusion` applied on macOS.
- **Cloud-sync exclusion:** Verified outside iCloud Drive / OneDrive / Dropbox roots.
- **Permissions:** `UMask=0077` (owner-only directories `0700` and files `0600`).

### 5.2 Key Hierarchy (Avoiding Windows 2,560-Byte Credential Cap)
- **Single 32-byte CSPRNG Master Key** stored in OS credential store (macOS signed-bundle Keychain ACL / Windows DPAPI Credential Manager / Linux Secret Service).
- **`HKDF-SHA256` Domain-Separated 256-bit Subkeys** (derived strictly in RAM, evicted on lock/sign-out):
  - `k_records` — Workfront dataset record blobs (`dataset_records`)
  - `k_diffs` — T1/T2/T3 change diffs & Heartbeat alerts
  - `k_checkpoints` — LangGraph thread state & chat messages (`EncryptedSqliteSaver`)
  - `k_memory` — User `MEMORY.md` & daily notes
  - `k_audit` — Local encrypted append-only audit trail

### 5.3 Storage & Ephemeral Search Architecture
- **Vanilla SQLite** with `PRAGMA journal_mode = WAL`, `PRAGMA temp_store = MEMORY`, and `PRAGMA secure_delete = ON`.
- **AES-256-GCM Blobs with AAD:** Every sensitive row stores `{ ciphertext, nonce, aad }` where `aad = f"{principal_id}|{table}|{record_id}|{schema_version}"`, defeating cross-row and cross-user ciphertext swap attacks.
- **Zero On-Disk FTS5 Tables:** Eliminates plaintext leaks in FTS5 shadow tables (`*_data`, `*_idx`, `*_docsize`) and `-wal` files.
- **Ephemeral `:memory:` FTS5:**
  - Hydrated asynchronously on sign-in/unlock (`< 1,000 ms` target for 200–5,000 rows; bounded memory cap).
  - Kept atomically synced on every T1/T2/T3 upsert and `TOMBSTONE` purge.
  - Closed immediately on lock or sign-out (zero disk persistence).
  - *Documented Escape Hatch:* Switch `StorageAdapter` to SQLCipher only if an individual user's active search index exceeds ~200 MB.
- **Virtual RAM-Only VFS (`EncryptedMemoryBackend`):** Implements the `deepagents` backend interface for `/datasets/` and `/memory/` strictly in RAM — zero materialized JSON/Markdown files on disk.
- **Copilot CLI Transcript Isolation:** Session persistence disabled or redirected to an ephemeral temp dir purged immediately after each turn.

---

## 6. Mandatory Forensic Canary CI Gate

**File:** `tests/security/test_forensic_canary.py`  
**Acceptance Target:** **`0` plaintext canary hits across the entire filesystem. Any hit fails CI immediately.**

### Canary Coverage
Unique high-entropy synthetic markers are planted across every sensitive path (plus a synthetic `ghp_` token and email marker):
- `PANOPOCKETS_CANARY_WF_9F2A` — Workfront records and custom `DE:` fields
- `PANOPOCKETS_CANARY_DIFF_6A4C` — Dataset change diffs & Heartbeat alerts
- `PANOPOCKETS_CANARY_CUR_7F1B` — Sync cursor state
- `PANOPOCKETS_CANARY_WORKIQ_7C1E` — Work IQ MCP email/Teams/SharePoint excerpts
- `PANOPOCKETS_CANARY_ATTACH_4B8D` — Per-turn drag-and-drop attachment & workspace file excerpts
- `PANOPOCKETS_CANARY_CHAT_3D5F` — Chat messages & LangGraph `EncryptedSqliteSaver` checkpoints
- `PANOPOCKETS_CANARY_MEM_8E1A` — User `MEMORY.md` writes
- `PANOPOCKETS_CANARY_AUD_2B9E` — Local encrypted audit trail payloads

### Full Session & Disk Byte-Scan
1. Execute full session: unlock → sync → ingest Work IQ & attachment → chat turn → checkpoint save → memory write → lock/sign-out.
2. Perform raw UTF-8 + UTF-16 byte scans across:
   - `~/.panopockets/` (including `*.sqlite`, `*-wal`, `*-shm`, metadata files)
   - Copilot CLI state/session/cache directories (`~/.copilot`, isolated temp dirs)
   - `TMPDIR` / sandbox temp directories
   - Application logs (`daemon.out.log`, `daemon.err.log`) and crash/trace files
3. Assert **`hits == 0`**.

### Failure Triage Rule
If any hit appears: **stop release**, inspect the offending file path, trace whether it originated from an unencrypted SQLite column, missing `temp_store = MEMORY`, accidentally enabled disk FTS5, unpurged Copilot session transcript, or verbose exception logger, fix root cause, and re-run cleanly.

---

## 7. Multi-Lane Concurrency Architecture (9 Isolated Lanes)

PanoPockets runs as a **single Uvicorn/daemon process** (preventing duplicate sync/heartbeat schedulers) with explicit isolation across **9 execution lanes** so slow background work never stalls interactive chat:

```mermaid
flowchart TB
    UI["Locked UI / Tray"]
    L9["Lane 9: SSE Streaming (maxsize=256) & Stage-1 Heartbeat"]
    L1["Lane 1: Interactive Chat (per-thread asyncio.Lock)"]
    L2["Lane 2: Workfront Sync (single-flight + global cap=1)"]
    L3["Lane 3: SQLite Writer Actor (single asyncio.Queue)"]
    L4["Lane 4: SQLite RO Pool (?mode=ro) + :memory: FTS5"]
    L5["Lane 5: Doc Parsing & Crypto (bounded ThreadPool/subprocess)"]
    L6["Lane 6: Copilot Runtime (OS Process 2, mode='empty')"]
    L7["Lane 7: Work IQ MCP Proxy (OS Process 3, circuit breaker)"]
    L8["Lane 8: Main DeepAgent Escalation (detached Last-Event-ID)"]

    UI <--> L9
    UI --> L1
    L1 --> L4
    L1 --> L3
    L1 --> L5
    L1 --> L6
    L1 --> L7
    L1 --> L8
    L2 --> L3
    L2 --> L4
    L2 --> L9
    L8 --> L9
```

| # | Lane | Isolation Mechanism | Backpressure / Failure Invariant |
|---:|---|---|---|
| **1** | **Interactive Chat** | High-priority bounded async tasks; per-`thread_id` `asyncio.Lock` serializes turns within one thread while distinct threads run in parallel | Thread 1 waiting on Main DeepAgent **never** blocks Thread 2 answering a local Workfront question |
| **2** | **Workfront Sync** | Coalescing scheduler, single-flight per-dataset lock, global semaphore (`1` in v1; configurable by tenant cap), `Retry-After` exponential backoff | **0 ms** queue dependency with Interactive Chat; missed ticks coalesce on sleep/wake (no 9 AM burst) |
| **3** | **SQLite Writes** | Dedicated serialized async writer actor (`asyncio.Queue`) on a dedicated worker thread | **Zero** `database is locked` errors under concurrent sync + chat + audit writes |
| **4** | **SQLite Reads** | Bounded pool of `?mode=ro` WAL connections + non-blocking `:memory:` FTS5 queries | Reads never stall behind writes |
| **5** | **Document Parsing & Crypto** | Bounded `ThreadPoolExecutor` / sandboxed subprocess for PDF/Office/CSV parsing + AES-GCM crypto | Heavy drag-and-drop attachments never block the `asyncio` event loop |
| **6** | **GitHub Copilot Runtime** | Dedicated OS subprocess (`OS Process 2`), health checks, turn timeouts, cancellation propagation | Crash/throttle restarts cleanly without killing daemon |
| **7** | **Microsoft Work IQ MCP** | Dedicated OS subprocess (`OS Process 3`) behind Python MCP Policy Proxy with bounded queue & circuit breaker | Entra re-auth or MCP crash isolates cleanly; never freezes Workfront or chat |
| **8** | **Main DeepAgent Escalation** | Detached cancellable background tasks persisted by `run_id` + `Last-Event-ID` cursor | Survives Wi-Fi drops, sleep/wake, and UI reloads without duplicate runs |
| **9** | **UI SSE Streaming & Heartbeat** | Bounded per-client queues (`maxsize=256`, drop/resync on slow consumer) + low-priority deterministic Heartbeat evaluator | Slow UI tab never backpressures producers; single process prevents duplicate schedulers |

---

## 8. Performance, Reliability & Security Budgets

| Metric | Target Budget | Verification Suite |
|---|---:|---|
| Cached Workfront A2UI surface first paint | **`< 500 ms`** | `tests/failure_sim/test_chaos_scenarios.py` + UI perf check |
| Deterministic Python A2UI builder execution | **`< 5 ms`** | Unit benchmark |
| Local UI action acknowledgement | **`< 150 ms`** | UI / daemon latency test |
| Ephemeral `:memory:` FTS5 hydration on unlock (200–5,000 rows) | **`< 1,000 ms`** | `tests/failure_sim/test_chaos_scenarios.py` |
| Healthy awake T1 hot polling cadence | **`60s ± 15% jitter`** | `tests/unit/test_phase4_sync.py`, `tests/failure_sim/test_chaos_scenarios.py` |
| Interactive chat blocked by background sync | **`0 ms`** | Lane isolation test (`tests/failure_sim/test_chaos_scenarios.py`) |
| Plaintext synthetic canary hits on disk (CI Gate) | **`0`** | `tests/security/test_forensic_canary.py` |
| Duplicate mutations after retry / nonce replay | **`0`** | `tests/failure_sim/test_chaos_scenarios.py` |
| Cross-user cache contamination on account switch | **`0`** | Multi-persona isolation test (`tests/unit/test_phase2_storage.py`, `tests/failure_sim/test_chaos_scenarios.py`) |
| Unapproved agent-accessible tools in `CopilotClient(mode="empty")` | **`0`** | `scripts/spike_copilot_sdk.py`, `tests/contract/test_port_conformance.py` |
| Single Workfront escalation envelope size | **`<= 16 KB`** | `tests/unit/test_phase5_agent_vertical_slice.py` |

---

## 9. Control-to-Test Verification Matrix

| Security / Reliability Control | Test Location |
|---|---|
| TUF-Lite tamper, rollback, expiry, revocation, extra file | `tests/unit/test_phase1_control_plane.py`, `tests/failure_sim/test_chaos_scenarios.py` |
| Skill parser strict YAML & Markdown boundary | `tests/unit/test_phase1_control_plane.py` |
| Multi-user HKDF/AES-GCM vault isolation & AAD swap rejection | `tests/unit/test_phase2_storage.py`, `tests/failure_sim/test_chaos_scenarios.py` |
| Zero plaintext leaks (SQLite, WAL, FTS5, Copilot, tmp, logs) | `tests/security/test_forensic_canary.py` |
| Hard deletes, revocations, child-only edits, incomplete page safety, 429 storm, skew | `tests/unit/test_phase4_sync.py`, `tests/failure_sim/test_chaos_scenarios.py` |
| Missing/invalid IPC token, foreign `Origin`, DNS rebinding, zero URL SSE tokens | `tests/unit/test_phase6_daemon_ipc.py` |
| Nonce replay, mutated HITL params, expired card, tainted auto-escalation block | `tests/unit/test_phase5_agent_vertical_slice.py`, `tests/failure_sim/test_chaos_scenarios.py` |
| A2UI `sendDataModel: false`, blocked remote images, foreign link blocking | `ui/` Vitest suite |
| Sleep/wake burst, mid-flight account switch (`session_generation`), `Last-Event-ID` resume | `tests/failure_sim/test_chaos_scenarios.py` |
| Drop-in office endpoint parity (all 10 ports) | `tests/contract/test_port_conformance.py`, `tests/contract/test_sandbox_probes.py` |
