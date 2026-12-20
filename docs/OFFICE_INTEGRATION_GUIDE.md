# PanoPockets — Office Laptop Integration & Migration Guide

**Document Owner:** Platform Engineering / Endpoint Engineering / Enterprise Security  
**Applies To:** Hardened v1 PoC → Enterprise Office Pilot Rollout (macOS & Windows)  
**Companion Docs:** [`PLAN.md`](PLAN.md) · [`CONTROL_PLANE_ADMIN_GUIDE.md`](CONTROL_PLANE_ADMIN_GUIDE.md) · [`SKILL_MD_REFERENCE.md`](SKILL_MD_REFERENCE.md) · [`A2UI_WORKFRONT_CATALOG.md`](A2UI_WORKFRONT_CATALOG.md) · [`SECURITY_AND_CONCURRENCY.md`](SECURITY_AND_CONCURRENCY.md)

---

## 1. Golden Migration Rule

> [!CAUTION]
> **NEVER copy personal laptop state onto an office laptop.**  
> Do **not** transfer `~/.panopockets/`, SQLite databases (`*.sqlite`, `*-wal`, `*-shm`), OS Keychain/DPAPI master keys, `install_salt`, OAuth/Copilot/Entra tokens, `MEMORY.md`, chat checkpoints, or local sandbox fixture bundles from a personal Mac onto a corporate machine.

Enterprise deployment always starts from a **clean slate**:
1. Deploy freshly built, signed, and notarized PanoPockets artifacts (or IT-approved pilot build).
2. Provision bootstrap TUF-Lite `root.json`, Control Plane URL, tenant/environment binding, and corporate Root CA bundle path via **MDM** (never manually edited on the endpoint).
3. Authenticate fresh against all four corporate identity domains (Automation Auth, GitHub Enterprise/EMU Copilot, Microsoft Entra/Work IQ, and Remote Main DeepAgent caller attribution).
4. Verify every adapter port passes `tests/contract/test_port_conformance.py` unchanged against staging/production endpoints before admitting pilot users.

---

## 2. Week-1 Enterprise Readiness Gate Checklist

Resolve all **7 items** during Week 1 on the office network before rolling PanoPockets out to pilot employees. **Any "No" activates a pre-built adapter or policy fallback** — no architectural rewrite is required.

| # | Gate Item | Owner | Verification Evidence | Go / No-Go Criteria | If Blocked / Pre-Built Fallback |
|---:|---|---|---|---|---|
| **1** | **GitHub Copilot CLI / SDK Org Policy & EMU** | GitHub / Platform Admin | Confirm Copilot SDK/CLI policy is enabled in target GitHub Enterprise / EMU org; run `scripts/spike_copilot_sdk.py` on an office laptop | All 5 Gate-0 checks pass: `mode="empty"` exposes 0 built-in tools, custom tool correlation & cancellation pass, 0 canary leaks in `~/.copilot`, latency < 2s overhead | Set `local_runtime.provider: corporate_gateway` in signed `policy.yaml` (**Option A**) |
| **2** | **Legal / Privacy / DPA Sign-Off (M365 + Workfront → GitHub Copilot)** | Enterprise Legal & InfoSec | Written approval confirming non-code corporate context (Workfront metadata, Work IQ excerpts, workspace files) may flow to GitHub Copilot models | Signed DPA / exception memo linked in release ticket | Flip **1 line** in signed `policy.yaml` (`local_runtime.provider: corporate_gateway`) to route local turns through Azure OpenAI / approved internal gateway |
| **3** | **Microsoft Work IQ Entra Tenant Admin Consent & M365 Copilot Licensing** | M365 Tenant Admin | Verify `@microsoft/workiq` Entra app consent, pilot user M365 Copilot licenses, and read-only governance policy in M365 Admin Center | Pinned/vendored `@microsoft/workiq` completes `get_schema` & bounded `fetch` through Python MCP Policy Proxy behind corporate TLS | Disable Work IQ in signed `connectors.yaml` (`workiq_mcp.enabled: false`); Workfront + Local Workspace + Main DeepAgent continue cleanly |
| **4** | **Adobe Workfront API Auth & Tenant Concurrency Cap** | Workfront Admin / Adobe | Confirm Automation Auth delegated OAuth flow, tenant API concurrency ceiling, and custom org status endpoint access | Sample user fetches T1 delta, `/count`, T2 `ID_Sort=asc` manifest, sibling datasets, and tenant status metadata without 403/5xx | Tune `poll_interval_seconds` / `tombstone_interval_seconds` in signed `skills/*.md`; deploy **Central Change-Detector** (§5) for >100 users |
| **5** | **Main DeepAgent Integration & Retention Contract** | Main DeepAgent Team | Confirm `/threads`, `/runs`, `/runs/stream`, `Last-Event-ID` resume contract, caller-attribution claim header, **and** written retention/no-training/thread-isolation commitment | Staging smoke test passes resumable stream + attribution header; written retention SLA archived | Keep M365 & local-file escalations blocked via DLP policy until signed off; permit Workfront-only or mock escalation |
| **6** | **Corporate TLS Proxy & CA Certificates (Zscaler / Netskope)** | Network Security / IT | Confirm root CA is trusted in OS cert store (`Keychain` / `Cert:\LocalMachine\Root`), PEM bundle path for `NODE_EXTRA_CA_CERTS`, and proxy env vars | `truststore` Python check, Node Work IQ HTTPS call, and Copilot CLI call all succeed with TLS verification **enabled** | Deliver CA bundle path + `HTTPS_PROXY`/`NO_PROXY` via MDM managed config (§4); **never** disable TLS verification |
| **7** | **Endpoint Packaging, MDM, PPPC & EDR Allowlisting** | Endpoint Engineering / SecOps | Signed/notarized macOS `.app` or Windows MSIX/signed binary, MDM profile pinning `root.json`, EDR exclusions for daemon + vendored Node/Work IQ + Copilot CLI | Zero Gatekeeper/SmartScreen blocks, zero EDR false-positive kills during 24h soak, Keychain/DPAPI prompt clean | Pilot with IT-approved developer signing cert while production notarization completes |

### Go-Live Sign-Off Record Template

```yaml
# Archive alongside release ticket prior to Pilot Cohort Wave 1
readiness_gate_version: "1.0"
date_utc: "YYYY-MM-DD"
target_environment: "staging | prod"
tenant_id: "<corporate-tenant-id>"
gates:
  copilot_org_emu:     { status: "PASS|FALLBACK", owner: "", ref: "" }
  legal_dpa_copilot:   { status: "PASS|FALLBACK", owner: "", ref: "" }
  workiq_entra_consent:{ status: "PASS|FALLBACK", owner: "", ref: "" }
  workfront_api_cap:   { status: "PASS|FALLBACK", owner: "", ref: "" }
  deepagent_retention: { status: "PASS|FALLBACK", owner: "", ref: "" }
  corp_tls_zscaler:    { status: "PASS|FALLBACK", owner: "", ref: "" }
  packaging_mdm_edr:   { status: "PASS|FALLBACK", owner: "", ref: "" }
approved_by_secops: ""
approved_by_platform: ""
```

---

## 3. Step-by-Step Swap-In for All 10 Hexagonal Ports

Every external dependency is defined as a Python `Protocol` in `panopockets/ports/`. Production builds bind adapters strictly via **build/signed-bundle environment configuration** (`environment: prod`) — end users **cannot** switch adapters to sandbox mocks locally.

```mermaid
flowchart LR
    Daemon["PanoPockets Local Daemon<br/>(Core Orchestration, Broker, Sync, A2UI)"]
    subgraph Ports["10 Hexagonal Port Protocols (panopockets/ports/)"]
        P1["1. ControlPlaneProvider"]
        P2["2. IdentityProvider"]
        P3["3. AutomationAuthProvider"]
        P4["4. KeyStoreProvider"]
        P5["5. DatasetSyncProvider"]
        P6["6. LocalAgentRuntime"]
        P7["7. WorkIQProvider"]
        P8["8. MainDeepAgentProvider"]
        P9["9. ActionAuthorizer"]
        P10["10. AuditSink"]
    end
    Daemon --> Ports
    Ports --> Prod["Office Enterprise Adapters<br/>(TUF-Lite, SSO, OBO, DPAPI/Keychain,<br/>Workfront, Copilot/Gateway, Work IQ,<br/>Main DeepAgent, Policy Gateway, SIEM)"]
```

### Port 1: `ControlPlaneProvider`
- **Personal Sandbox:** Local FastAPI TUF-Lite server (`panopockets/control_plane/server.py`) with fault-injection endpoints (tamper, rollback, expiry, revocation, extra file).
- **Office Production:** Enterprise HTTPS static/API origin serving signed `root.json`, `timestamp.json`, `manifest.json` (each a `SignedEnvelope` with inline `signatures`), and immutable content files behind corporate CDN/WAF.
- **Swap-In Steps:**
  1. Generate production dual-key Ed25519 hierarchy (offline Root, rotatable Targets, short-lived Timestamp) per [`CONTROL_PLANE_ADMIN_GUIDE.md`](CONTROL_PLANE_ADMIN_GUIDE.md).
  2. Set `control_plane_url`, `tenant_id`, `environment: "prod"`, and pinned `root.json` via MDM managed preferences.
  3. Publish signed bundle with `bundle_version: 1` and verify SHA-256 + `min_daemon_version` + `expires_at`.
- **Verification:** Confirm daemon refuses a downgraded `bundle_version`, rejects a tampered file, and degrades to Read-Only Offline Mode after `expires_at`.
- **Rollback:** Never downgrade `bundle_version` — publish a **higher** monotonic `bundle_version` containing the previous known-good payload.

### Port 2: `IdentityProvider`
- **Personal Sandbox:** Synthetic multi-persona switcher (`alex.rivera@acme-synth.example`, `priya.nair@acme-synth.example`).
- **Office Production:** Corporate SSO / IdP (OIDC PKCE with system browser / OS SSO broker) returning verified `(issuer, tenant_id, subject_oid)`, paired with Entra `(entra_tenant_id, entra_oid)` and GitHub `(github_login, enterprise_slug)` binding checks.
- **Swap-In Steps:**
  1. Register native desktop redirect URI (custom scheme or loopback RFC 8252) in corporate IdP.
  2. Configure `issuer`, `tenant_id`, `client_id`, and allowed GitHub enterprise/EMU slug in signed `automation_auth.yaml`.
  3. Enforce opaque vault key derivation: `HMAC-SHA256(install_salt, f"{issuer}|{tenant_id}|{subject_oid}")[:24]`.
  4. Disable any silent fallback to ambient CLI env vars (`GITHUB_TOKEN`, `GH_TOKEN`).
- **Verification:** Switch between two corporate test accounts; assert `session_generation` increments, stale inflight responses drop, and Vault A records never appear in Vault B.

### Port 3: `AutomationAuthProvider`
- **Personal Sandbox:** `mock_automation_auth.py` minting short-lived synthetic scoped JWTs with simulated expiry/revocation/403 triggers.
- **Office Production:** Adapter calling the existing corporate **Automation Authorization System** to mint short-lived, per-user, audience- and scope-restricted delegated tokens (OBO / delegated grants) **server-side**.
- **Swap-In Steps:**
  1. Implement `AutomationAuthProvider` calling the corporate token-exchange endpoint over `truststore`-verified TLS.
  2. Enforce scope allowlists per connector (`workfront:read`, `workiq:read`) defined in signed `automation_auth.yaml`.
  3. Store **zero** long-lived service keys or client secrets on employee laptops; cache short-lived access tokens strictly in memory with proactive refresh.
  4. Map `401`/`403`/revocation responses to clean interactive re-authentication prompts (never infinite retry loops).
- **Verification:** Revoke a test user's token mid-session; confirm sync pauses cleanly and UI prompts re-auth within one tick.

### Port 4: `KeyStoreProvider`
- **Personal Sandbox:** macOS Keychain dev namespace (`panopockets-dev`) storing a single 32-byte random master key.
- **Office Production:**
  - **macOS:** Signed-bundle-ACL-bound Keychain item (`kSecAttrAccessibleWhenUnlockedThisDeviceOnly`, service `com.panopockets.vault`).
  - **Windows:** DPAPI / Windows Credential Manager storing **only** the 32-byte master key (well under the 2,560-byte Credential Manager limit).
  - **Linux (if piloted):** Secret Service API / `libsecret` (`keyring`).
- **Swap-In Steps:**
  1. Build and sign macOS `.app` / Windows binary so OS ACLs bind securely to the signed publisher identity (prevents unsigned-process read access).
  2. Verify `HKDF-SHA256` derives all 5 domain subkeys (`k_records`, `k_diffs`, `k_checkpoints`, `k_memory`, `k_audit`) strictly in memory and zeroes/evicts references on lock/sign-out.
- **Verification:** Run `tests/security/test_forensic_canary.py` on an office laptop; assert `0` plaintext canary hits across disk, WAL, temp, logs, and Credential Store.

### Port 5: `DatasetSyncProvider`
- **Personal Sandbox:** `mock_workfront_api.py` simulating Projects, Tasks, Issues, Approvals, Notes, custom statuses, `DE:` fields, hard deletes, revocations, 2,000-row pagination, `429 Retry-After`, and clock skew.
- **Office Production:** Direct **Adobe Workfront REST API** using the tiered poller (T1 60s delta + T1b `/count` drop sentinel + T2 `ID_Sort=asc` Tombstone Manifest + T3 sibling datasets & projected content hashes + 24h daily reconcile) — OR the **Central Change-Detector** adapter (§5) for >100-user fleets.
- **Swap-In Steps:**
  1. Set tenant Workfront base URL in signed `connectors.yaml` and `skills/workfront_*.md` `allowed_hosts` (remember: Adobe Workfront **Event Subscriptions are NOT enabled**).
  2. Wire `WorkfrontMetadataAdapter` to fetch org/group custom statuses dynamically (`status` → `{ label, equatesWith, colorToken }`) — do **not** assume hardcoded `CUR`/`INP`/`CPL`.
  3. Confirm `max_concurrent_requests: 1` (or tenant-approved cap) and validate `$$LIMIT=2000` + `$$FIRST` pagination against the largest pilot user's scope.
  4. Verify `projected_hash_fields` covers custom-form `DE:` keys and child refs (`assignments:ID`, `lastNoteID`) used by your org.
- **Verification:** Run `tests/contract/test_port_conformance.py` + `tests/failure_sim/test_chaos_scenarios.py` + live hard-delete/unassignment/revocation drills on a staging Workfront sandbox project; confirm `TOMBSTONE` purges SQLite + `:memory:` FTS5 cleanly with zero false tombstones on simulated Page-2 errors.

### Port 6: `LocalAgentRuntime`
- **Personal Sandbox:** `CopilotClient(mode="empty")` (when authenticated) + deterministic `SandboxFakeRuntime` for offline CI.
- **Office Production (Default — Option C):** `CopilotClient(mode="empty")` bound to the employee's GitHub Enterprise / EMU login (zero ambient shell/file/MCP tools).
- **Office Production (Legal Fallback — Option A):** `CorporateGatewayRuntime` targeting Azure OpenAI / approved enterprise LLM gateway.
- **Swap-In Steps:**
  1. Execute `scripts/spike_copilot_sdk.py` on a managed office laptop under corporate TLS proxy.
  2. Confirm ephemeral Copilot CLI session dir isolation & purge (zero canary leaks under `~/.copilot`).
  3. Verify Enterprise Managed Users (EMU) org slug matches signed `policy.yaml`.
  4. **If Legal blocks M365/Workfront → Copilot:** Change **one line** in signed `policy.yaml`:
     ```yaml
     local_runtime:
       provider: corporate_gateway   # was: copilot_empty
     ```
     *(Configure the approved corporate LLM gateway endpoint & deployment in signed policy/environment config.)* Publish a new monotonic TUF-Lite bundle. Zero client code changes; LangGraph shell, Capability Broker, Workfront A2UI builders, sync engine, and Work IQ proxy remain 100% unchanged.
- **Verification:** Confirm `0` unapproved tools accessible during turn execution and `0` canary strings left on disk after turn completion.

### Port 7: `WorkIQProvider`
- **Personal Sandbox:** `mock_workiq_mcp.py` (real stdio MCP server with synthetic emails, calendar, Teams, SharePoint + planted indirect prompt injection + fault triggers) behind the **real Python MCP Policy Proxy**.
- **Office Production:** **Pinned, hash-verified, vendored `@microsoft/workiq` package** running on an IT-approved Node runtime behind the **exact same Python MCP Policy Proxy** (`connectors/workiq_proxy.py`).
- **Swap-In Steps:**
  1. **Verify `npx -y` is NOT used anywhere.** Vendor `@microsoft/workiq` at an exact version, record its SHA-256 digest in TUF-Lite `manifest.json` (`connectors.yaml`), and deploy via signed installer / MDM.
  2. Propagate `NODE_EXTRA_CA_CERTS` and corporate proxy env vars into the Work IQ child process (§4).
  3. Verify proxy read-only tool allowlist (`fetch`, `get_schema`, bounded `ask`; blocks `create_entity`, `update_entity`, `do_action`, unsafe `call_function`).
  4. Verify OData allowlisted collections, `$top <= 25`, `$select` caps, body truncation, `source=M365_WORKIQ, trusted=False` taint stamping, and error-in-200 / Conditional Access re-auth surfacing.
- **Rollback:** Set `workiq_mcp.enabled: false` in signed `connectors.yaml` and publish a higher `bundle_version`.

### Port 8: `MainDeepAgentProvider`
- **Personal Sandbox:** `mock_deepagent_server.py` (mock LangGraph Agent Server implementing `/threads`, `/runs`, `/runs/stream`, `Last-Event-ID` resume, step traces, interrupts, disconnects).
- **Office Production:** Existing **Remote Main LangGraph DeepAgent** called *as-is* via `langgraph-sdk` / enterprise gateway under **Main DeepAgent's own credentials, models, and backend**.
- **Swap-In Steps:**
  1. Populate `deepagent.yaml` in the signed bundle with the production base URL, TLS settings, allowed escalation classifications (block `Confidential+`!), and `max_envelope_bytes: 16384`.
  2. Ensure **zero GitHub Copilot tokens** are ever forwarded to Main DeepAgent.
  3. Attach signed caller-attribution claim `(issuer, tenant_id, subject_oid)` and `payload_sha256` on every escalation request.
  4. Confirm detached resumable `run_id` + `Last-Event-ID` streaming survives Wi-Fi blip and laptop sleep/wake without duplicate run creation.
- **Verification:** Trigger a tainted escalation; verify daemon-authored `EscalationConsentCard` appears, payload matches `sha256(canonical_payload)`, mid-stream disconnect resumes cleanly, and audit receipt records metadata only.

### Port 9: `ActionAuthorizer`
- **Personal Sandbox:** Daemon-owned `ActionIntent` engine executing against **mock mutations** only.
- **Office Production (v1):** **Live corporate connectors remain READ-ONLY.** `ActionAuthorizer` protects escalation consent cards and mock HITL verification.
- **Office Production (Future Write-Enabled v2):** Pair the daemon's immutable `ActionIntent` (`csprng_nonce`, `params_sha256`, `target_revision`, `expires_at`, single-use) with:
  1. **Enterprise Policy Gateway** server-side revalidation of scope, target revision, and idempotency key.
  2. Optional step-up auth (Touch ID / Windows Hello / MFA) for high-risk `action_type` values.
  3. Explicit per-`action_type` allowlist in signed `policy.yaml`.
- **Verification:** Replay a consumed nonce, submit mutated parameters, and submit an expired card — all three must fail deterministically.

### Port 10: `AuditSink`
- **Personal Sandbox:** Append-only encrypted local audit log (encrypted with `k_audit`; zero secret/email/body plaintext).
- **Office Production:** Encrypted local durable queue + batched shipper to central tamper-resistant corporate SIEM / audit sink (Splunk HEC / Sentinel / internal gRPC collector) using corporate TLS.
- **Swap-In Steps:**
  1. Configure central sink URL, batch interval, retry backoff, and max offline queue cap in signed `policy.yaml`.
  2. Verify audit event schema contains **only** operational metadata (`event_id`, `timestamp_utc`, `opaque_principal_id`, `session_generation`, `action_type`, `resource_ids`, `payload_sha256`, `bundle_version`, `outcome`, `reason_code`) — **never** bearer tokens, raw prompts, full email bodies, or local file contents.
- **Verification:** Run Forensic Canary test against exported SIEM payloads; assert `0` canary strings appear.

---

## 4. Corporate TLS Interception (Zscaler / Netskope / Enterprise PKI)

> [!WARNING]
> **NEVER** set `verify=False`, `PYTHONHTTPSVERIFY=0`, `NODE_TLS_REJECT_UNAUTHORIZED=0`, or `rejectUnauthorized: false` to "fix" proxy certificate errors. That silently defeats TLS authentication for corporate credentials and TUF-Lite metadata fetches.

### Architecture
1. **Python Daemon (`truststore`):** At process boot (`panopockets/common/tls.py`), `truststore.inject_into_ssl()` instructs `httpx`, `langgraph-sdk`, `uvicorn`, and stdlib `ssl` to validate against the **OS native trust store** (macOS Keychain / Windows Cert Store / Linux system CA store), automatically picking up MDM-installed Zscaler/Netskope root CAs.
2. **Node Subprocess (`@microsoft/workiq`):** Node does not always consult the OS Keychain/Cert Store by default. The daemon explicitly passes `NODE_EXTRA_CA_CERTS=<corp_ca_pem_path>` into the Work IQ child process environment.
3. **GitHub Copilot CLI / SDK:** Receives the same CA path (`SSL_CERT_FILE`, `NODE_EXTRA_CA_CERTS`) and proxy environment (`HTTPS_PROXY`, `HTTP_PROXY`, `NO_PROXY`) managed by the daemon.
4. **Mandatory Loopback Bypass:** Always include `NO_PROXY=127.0.0.1,localhost,::1` (and lowercase `no_proxy`) so local daemon IPC and Vite dev traffic **never** hairpins through Zscaler/Netskope!

### Platform CA Bundle Paths & Verification Commands

| Platform | Typical Corporate Root CA Source | Verification Command |
|---|---|---|
| **macOS** | Exported PEM from System Keychain (e.g., `/Library/Application Support/EnterprisePKI/corp-root-ca.pem`) | `security find-certificate -a -p /Library/Keychains/System.keychain \| grep -c "BEGIN CERTIFICATE"`<br>`security verify-cert -c /Library/Application\ Support/EnterprisePKI/corp-root-ca.pem` |
| **Windows** | Machine Root store (`Cert:\LocalMachine\Root`) + exported PEM for Node (e.g., `C:\ProgramData\EnterprisePKI\corp-root-ca.pem`) | `Get-ChildItem Cert:\LocalMachine\Root \| Where-Object Subject -match "Zscaler\|Netskope\|Corp"` |
| **Linux** | `/etc/pki/ca-trust/source/anchors/corp-root-ca.pem` or `/usr/local/share/ca-certificates/corp-root-ca.crt` | `openssl verify -CAfile /etc/ssl/certs/ca-certificates.crt /path/to/leaf.pem` |

### Verifying All 3 Runtimes Behind Corporate Proxy

```bash
# 1. Python + truststore check (must succeed with full TLS verification)
.venv/bin/python -c "import truststore, httpx; truststore.inject_into_ssl(); r = httpx.get('https://your-workfront-tenant.my.workfront.com/attask/api/v18.0/metadata'); print(r.status_code)"

# 2. Node (Work IQ runtime) check with NODE_EXTRA_CA_CERTS
NODE_EXTRA_CA_CERTS="/Library/Application Support/EnterprisePKI/corp-root-ca.pem" \
  node -e "fetch('https://login.microsoftonline.com/.well-known/openid-configuration').then(r => console.log(r.status))"

# 3. Verify NO_PROXY protects loopback IPC
env | grep -i proxy
```

### Common Corporate Proxy Failure Matrix

| Symptom | Root Cause | Fix |
|---|---|---|
| Python succeeds, Node Work IQ fails with `UNABLE_TO_GET_ISSUER_CERT_LOCALLY` | Node ignores OS trust store | Set `NODE_EXTRA_CA_CERTS` to full PEM chain (Root + Intermediate) in MDM/service env |
| `httpx` hangs or returns `502` hitting `127.0.0.1` | Loopback traffic sent to corporate proxy | Add `127.0.0.1,localhost,::1` to both `NO_PROXY` and `no_proxy` |
| Zscaler SSL inspection breaks pinned cert check | Hardcoded leaf certificate pin in client config | Do **not** pin leaf TLS certs; rely on OS trust store + **TUF-Lite Ed25519 signatures** for Control Plane integrity |
| Work IQ hangs during Entra redirect | Conditional Access / proxy auth prompt swallowed | Check Work IQ proxy logs for error-in-200 / CA code; trigger interactive OS browser auth |
| Copilot CLI fails with `ECONNRESET` or 407 | Proxy requires auth or blocks WebSocket/SSE upgrades | Allowlist GitHub Copilot endpoints in Zscaler/Netskope SSL bypass / proxy PAC per GitHub docs |

---

## 5. >100-User Fleet Scale: Central Change-Detector Escape Hatch

Because Adobe Workfront **Event Subscriptions are NOT enabled**, direct laptop polling scales linearly with `(users × datasets)`:

| Fleet Size | Datasets / User | Poll Cadence | Approximate Daily Workfront API Calls |
|---:|---:|---:|---:|
| 10 pilot users | 5 sibling datasets | 60s | ~72,000 req/day (+ T2 manifest) |
| 100 users | 10 datasets | 60s | ~1,440,000 req/day |
| **1,000 users** | **20 datasets** | **60s** | **~28,800,000 req/day** *(exceeds typical tenant quotas)* |

### Escape-Hatch Architecture (~1,000× Reduction)

Deploy an optional lightweight **Central Change-Detector Service** inside your corporate network — **zero client business-logic changes** because it plugs directly behind `DatasetSyncProvider`:

```mermaid
flowchart TB
    WF["Adobe Workfront REST API<br/>(NO Event Subscriptions required)"]
    CD["Central Change-Detector Service<br/>• Single tenant-wide poller (1×/min)<br/>• Query: ID,objCode,projectID,lastUpdateDate<br/>• Publishes DIRTY IDs ONLY (zero record payloads!)<br/>• Emits monotonic sequence cursor"]
    L1["Laptop A (User Alex)<br/>Delegated Token A"]
    L2["Laptop B (User Priya)<br/>Delegated Token B"]

    CD -->|"1 tenant poll/min"| WF
    L1 -->|"1. Poll dirty IDs since cursor"| CD
    L2 -->|"1. Poll dirty IDs since cursor"| CD
    L1 -->|"2. Fetch ID_Mod=in under User A token<br/>(403/missing → immediate TOMBSTONE)"| WF
    L2 -->|"2. Fetch ID_Mod=in under User B token<br/>(403/missing → immediate TOMBSTONE)"| WF
```

### Key Security & Operational Properties
1. **Zero Data Leakage / Zero ACL Bypass:** The Change-Detector caches and publishes **only** `(objCode, ID, projectID, lastUpdateDate, change_seq)` — **never** titles, descriptions, comments, emails, or custom fields. Each laptop fetches actual record payloads via `ID_Mod=in` **strictly under its own user-delegated token**. If the user lacks access, Workfront returns empty/`403`, and the laptop immediately tombstones any stale local copy.
2. **Hard Deletes & Revocations:** Combine Change-Detector dirty-ID feed with a low-frequency per-user T2 Tombstone Manifest (or detector-emitted deletion diffs when comparing tenant ID sets).
3. **Configuration Switch (Signed `connectors.yaml`):**
   ```yaml
   workfront:
     mode: polling_only
     event_subscriptions_enabled: false
     fleet_change_detector:
       enabled: true               # was: false
       endpoint_url: "https://wf-changes.corp.example/v1/dirty-ids"
   ```
4. **Thundering-Herd Protection:** When operating >100 users, configure the adapter **not** to automatically fall back to direct laptop polling on a brief detector restart — otherwise 1,000 laptops suddenly hammer Workfront directly. Instead, laptops retain cached records with honest *Upstream Freshness* timestamps and jittered detector reconnects.

---

## 6. Endpoint Packaging, OS Auto-Start & EDR Allowlisting

### Service Templates (`desktop/service_templates/`)
- **macOS (`com.panopockets.daemon.plist`):** Installed to `~/Library/LaunchAgents/`. Uses `ProcessType: Standard`, `LowPriorityIO: false`, `LowPriorityBackgroundIO: false` (App Nap awareness so 60s poll timers are not throttled), `Umask: 63` (`0077`), `ExitTimeOut: 30`, and `LimitLoadToSessionType: Aqua` (required for Keychain ACL & wake notifications). Load via:
  ```bash
  launchctl bootstrap gui/$(id -u) ~/Library/LaunchAgents/com.panopockets.daemon.plist
  ```
- **Windows (`panopockets-task.xml`):** Imported per-user via Task Scheduler with `LogonType=InteractiveToken`, `RunLevel=LeastPrivilege` (NEVER `SYSTEM` or Admin), `MultipleInstancesPolicy=IgnoreNew`, `DisallowStartIfOnBatteries=false`, `RunOnlyIfNetworkAvailable=false`, and `ExecutionTimeLimit=PT0S`:
  ```powershell
  schtasks /Create /TN "PanoPockets\LocalDaemon" /XML "panopockets-task.xml"
  ```
- **Linux (`panopockets.service`):** Installed to `~/.config/systemd/user/` with `UMask=0077`, `NoNewPrivileges=yes`, `LimitNOFILE=4096`, `EnvironmentFile=-%h/.config/panopockets/env`:
  ```bash
  systemctl --user daemon-reload && systemctl --user enable --now panopockets.service
  ```

### MDM / PPPC / EDR Checklist
- **macOS Notarization & PPPC:** Code-sign with Developer ID Application certificate, enable Hardened Runtime, notarize & staple, and deploy TCC/PPPC profile if needed (no ambient `~/Documents`/`~/Desktop`/`~/Downloads` access is requested!).
- **Windows Signing:** Sign executables/MSIX with EV Code Signing certificate (matching DPAPI/Credential Manager expectations).
- **EDR Allowlisting (CrowdStrike / Defender / SentinelOne):** Allowlist the signed `panopockets` daemon binary, vendored Node binary running pinned `@microsoft/workiq`, and GitHub Copilot CLI binary. Inform SecOps that **zero `npx -y` runtime downloads** occur and **zero ambient shell tools** are enabled in `CopilotClient(mode="empty")`.
- **Backup & Indexing Exclusions:** Verify `~/.panopockets/users/*` contains `.metadata_never_index` (Spotlight), is registered with `tmutil addexclusion` (Time Machine), and sits outside OneDrive/iCloud/Dropbox sync roots.

---

## 7. Day-1 Office Smoke Test & Pilot Cutover Runbook

Run these checks verbatim on the first managed office laptop (zero code edits to tests):

1. **Install fresh signed build + MDM profile** (verify `root.json` pinned, Control Plane reachable via corporate TLS).
2. **Verify TUF-Lite bundle load:** `panopockets status` confirms `bundle_version`, `tenant_id`, `environment=prod`, and `offline_read_only=false`.
3. **Run reusable contract conformance suite against staging:**
   ```bash
   PANOPOCKETS_ENV=staging .venv/bin/pytest tests/contract/test_port_conformance.py tests/contract/test_sandbox_probes.py -v
   ```
4. **Run Forensic Canary CI Gate on the corporate host:**
   ```bash
   .venv/bin/pytest tests/security/test_forensic_canary.py -v
   # Mandatory acceptance criterion: 0 plaintext canary hits
   ```
5. **Verify UI locked state:** Confirm **zero** settings/skill/endpoint editing screens exist, Sign-In Gate shows all 4 bound auth statuses, and Freshness Strip displays both *Last Verified Sync* and *Upstream Freshness*.
6. **Verify Tray / Lock / Sign-Out:** Run `desktop/tray.py` (or packaged tray) and trigger **Lock Vault** → confirm `:memory:` FTS5 closes and re-auth/unlock restores search in `< 1,000 ms`.
7. **24-Hour Soak & Sleep/Wake Check:** Close laptop lid for 30+ minutes, wake, confirm T1/T2 coalesce cleanly with zero duplicate alerts and zero burst 429s.
8. **Pilot Rollback Criteria:** Immediately publish a higher `bundle_version` with `workiq_mcp.enabled: false`, `local_runtime.provider: corporate_gateway`, or disabled escalation policy (or disable via MDM) if: (a) any plaintext canary leak is found, (b) any cross-user data leak occurs, (c) Workfront tenant 429 rate exceeds agreed threshold for >15 minutes, or (d) any unauthorized egress/tool invocation is logged in SIEM.
