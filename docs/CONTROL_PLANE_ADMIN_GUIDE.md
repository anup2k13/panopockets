# PanoPockets — Control Plane Administration Guide (TUF-Lite)

**Document Owner:** Platform Engineering / Security Engineering  
**Applies To:** Signed Admin Control Plane Bundles, Key Lifecycle, Offline Lease & MDM Bootstrap  
**Companion Docs:** [`PLAN.md`](PLAN.md) · [`OFFICE_INTEGRATION_GUIDE.md`](OFFICE_INTEGRATION_GUIDE.md) · [`SKILL_MD_REFERENCE.md`](SKILL_MD_REFERENCE.md) · [`SECURITY_AND_CONCURRENCY.md`](SECURITY_AND_CONCURRENCY.md)

---

## 1. Why TUF-Lite (Not Bare Ed25519 Manifest Signing)

PanoPockets forbids end users from editing skills, prompts, endpoints, or security policies. However, **bare Ed25519 signature checks on a single manifest file are insufficient** because they fail against three classic update attacks:

| Attack | Why Bare Signing Fails | How TUF-Lite Stops It |
|---|---|---|
| **Rollback / Downgrade Attack** | An attacker replays an older legitimately signed bundle with looser `allowed_hosts` or disabled DLP rules | Strictly monotonic **`bundle_version`** persisted locally; daemon unconditionally rejects `bundle_version < current_verified_version` |
| **Freeze Attack** | A network attacker caches and serves the same valid bundle forever, hiding emergency revocations | Short-lived **`timestamp.json`** with UTC `issued_at` / `expires_at` (24h freshness, 72h offline grace lease → Read-Only Offline Mode) |
| **Key-Compromise Bricking** | Rotating a single hardcoded public key requires shipping an emergency app update first | **Dual-key / threshold role separation**: offline **Root Key(s)** (`root.json`) delegate to rotatable **Targets/Release** and **Timestamp** keys |
| **Cross-Environment Replay** | A `sandbox` bundle with permissive hosts is replayed onto a `prod` laptop | Signed `tenant_id` and `environment` fields verified strictly against MDM-pinned daemon binding |

> [!NOTE]
> **Honest Threat Model:** TUF-Lite guarantees supply-chain integrity and rollback protection against network attackers and standard users. It is **not** a substitute for server-side authorization against a hostile local OS administrator (see [`SECURITY_AND_CONCURRENCY.md`](SECURITY_AND_CONCURRENCY.md#1-honest-3-tier-threat-model)).

---

## 2. Key Hierarchy & Storage Separation

```mermaid
flowchart TB
    Root["Offline Root Key(s) (Ed25519, threshold k-of-n)<br/>Stored offline: HSM / YubiKey / air-gapped vault<br/>Signs: root.json ONLY (versioned N → N+1)"]
    Targets["Release / Targets Key (Ed25519)<br/>CI/Release KMS or hardware token<br/>Signs: manifest.json (files map, version, policy)"]
    Timestamp["Timestamp Key (Ed25519)<br/>Automated signing service KMS<br/>Signs: timestamp.json (short TTL: 24h–72h)"]

    Root -->|"Delegates trust in root.json"| Targets
    Root -->|"Delegates trust in root.json"| Timestamp
    Targets --> Manifest["manifest.json + exact bundle files"]
    Timestamp --> TS["timestamp.json (references manifest sha256 + version)"]
```

| Role | Key Type | Storage / Access | Rotation Cadence | Signs |
|---|---|---|---|---|
| **Root** (`root`) | Ed25519 (recommended 2-of-3 quorum in prod) | Offline hardware tokens / HSM; **never** on CI runners or laptops | Annually (or on custodian departure / suspected compromise) | `root.json` (versioned) |
| **Release / Targets** (`targets`) | Ed25519 (1-of-1 or 2-of-2) | Release pipeline KMS with branch-protected human approval | Quarterly (every 90 days) | `manifest.json` |
| **Timestamp** (`timestamp`) | Ed25519 | Dedicated automated signer KMS (no access to Targets/Root keys) | Monthly (or automated every 30 days) | `timestamp.json` |

---

## 3. Signed Metadata Schemas

All metadata uses canonical UTF-8 JSON wrapped in a `SignedEnvelope` (`{ "signed": { ... }, "signatures": [ { "key_id", "sig_b64" } ] }`) matching `panopockets/common/models.py` and `panopockets/control_plane/tuf_signer.py`.

### 3.1 `root.json` (Pinned via MDM Bootstrap)

```json
{
  "signed": {
    "schema_version": "1.0",
    "root_version": 1,
    "tenant_id": "acme-corp-prod",
    "environment": "prod",
    "issued_at": "2026-12-01T00:00:00Z",
    "expires_at": "2027-12-01T00:00:00Z",
    "keys": {
      "root-key-2026-a": {
        "key_id": "root-key-2026-a",
        "keytype": "ed25519",
        "public_key_b64": "<base64-32-byte-pubkey>",
        "role": "root",
        "created_at": "2026-12-01T00:00:00Z",
        "expires_at": "2027-12-01T00:00:00Z",
        "revoked": false
      },
      "root-key-2026-b": {
        "key_id": "root-key-2026-b",
        "keytype": "ed25519",
        "public_key_b64": "<base64-32-byte-pubkey>",
        "role": "root",
        "created_at": "2026-12-01T00:00:00Z",
        "expires_at": "2027-12-01T00:00:00Z",
        "revoked": false
      },
      "targets-key-2026-q4": {
        "key_id": "targets-key-2026-q4",
        "keytype": "ed25519",
        "public_key_b64": "<base64-32-byte-pubkey>",
        "role": "targets",
        "created_at": "2026-12-01T00:00:00Z",
        "expires_at": "2027-03-01T00:00:00Z",
        "revoked": false
      },
      "timestamp-key-2026-12": {
        "key_id": "timestamp-key-2026-12",
        "keytype": "ed25519",
        "public_key_b64": "<base64-32-byte-pubkey>",
        "role": "timestamp",
        "created_at": "2026-12-01T00:00:00Z",
        "expires_at": "2027-01-01T00:00:00Z",
        "revoked": false
      }
    },
    "roles": {
      "root":      { "key_ids": ["root-key-2026-a", "root-key-2026-b"], "threshold": 2 },
      "targets":   { "key_ids": ["targets-key-2026-q4"], "threshold": 1 },
      "timestamp": { "key_ids": ["timestamp-key-2026-12"], "threshold": 1 }
    },
    "revoked_key_ids": []
  },
  "signatures": [
    { "key_id": "root-key-2026-a", "sig_b64": "<ed25519-sig>" },
    { "key_id": "root-key-2026-b", "sig_b64": "<ed25519-sig>" }
  ]
}
```

### 3.2 `manifest.json` (Signed by Targets / Release Role)

```json
{
  "signed": {
    "schema_version": "1.0",
    "bundle_version": 42,
    "min_daemon_version": "0.1.0",
    "tenant_id": "acme-corp-prod",
    "environment": "prod",
    "issued_at": "2026-12-20T09:00:00Z",
    "expires_at": "2027-01-19T09:00:00Z",
    "files": {
      "SOUL.md":                        { "sha256": "<hex>", "size_bytes": 4120 },
      "HEARTBEAT.md":                   { "sha256": "<hex>", "size_bytes": 3280 },
      "policy.yaml":                    { "sha256": "<hex>", "size_bytes": 2415 },
      "deepagent.yaml":                 { "sha256": "<hex>", "size_bytes": 1190 },
      "automation_auth.yaml":           { "sha256": "<hex>", "size_bytes": 1024 },
      "connectors.yaml":                { "sha256": "<hex>", "size_bytes": 1840 },
      "skills/workfront_projects.md":   { "sha256": "<hex>", "size_bytes": 2890 },
      "skills/workfront_tasks.md":      { "sha256": "<hex>", "size_bytes": 2740 },
      "skills/workfront_issues.md":     { "sha256": "<hex>", "size_bytes": 2310 },
      "skills/workfront_approvals.md":  { "sha256": "<hex>", "size_bytes": 2190 },
      "skills/workfront_notes.md":      { "sha256": "<hex>", "size_bytes": 1980 }
    },
    "pinned_artifacts": {
      "workiq_mcp": "<pinned-package-sha256-hex>"
    }
  },
  "signatures": [
    { "key_id": "targets-key-2026-q4", "sig_b64": "<ed25519-sig>" }
  ]
}
```

### 3.3 `timestamp.json` (Signed by Short-Lived Timestamp Role)

```json
{
  "signed": {
    "schema_version": "1.0",
    "timestamp_version": 108,
    "bundle_version": 42,
    "manifest_sha256": "<hex-sha256-of-canonical-manifest.signed>",
    "manifest_size_bytes": 1684,
    "root_version": 1,
    "tenant_id": "acme-corp-prod",
    "environment": "prod",
    "issued_at": "2026-12-20T09:00:00Z",
    "expires_at": "2026-12-23T09:00:00Z"
  },
  "signatures": [
    { "key_id": "timestamp-key-2026-12", "sig_b64": "<ed25519-sig>" }
  ]
}
```

> [!IMPORTANT]
> **Exact File Set Rule:** `manifest.json.files` is both an allowlist and a completeness check. The daemon **rejects** the bundle if any listed file is **modified**, **missing**, has a mismatched `size_bytes`/`sha256`, **or** if any **unexpected extra file** exists in the staged bundle directory.

---

## 4. Reference Bundle Layout (`control_plane_bundle/`)

| File | Owned By | Purpose |
|---|---|---|
| `SOUL.md` | Product / Legal / Security | Trusted assistant persona, tone, behavioral boundaries (strictly separate from user `MEMORY.md`) |
| `HEARTBEAT.md` | Platform / Workfront Admin | Stage-1 deterministic proactive rule config + alert dedup + daily LLM summary budget |
| `policy.yaml` | InfoSec / Legal | `local_runtime.provider` (`copilot_empty` or `corporate_gateway`), DLP secret/PII rules, `Confidential+` block, workspace bounds (max file size, RO default), A2UI caps (`max_component_depth: 12`, `max_component_count: 250`), offline grace lease |
| `deepagent.yaml` | Main DeepAgent Team | Endpoint contract, max envelope bytes (`16384`), caller-attribution scheme, allowed escalation sources |
| `automation_auth.yaml` | IAM / Platform | Delegated scopes, token lifetime expectations, issuer/tenant binding, GitHub EMU/org allowlist |
| `connectors.yaml` | Integration Ops | Pinned Work IQ artifact version & digest, OData path/`$top`/`$select` caps, Workfront sync mode (`direct_polling` vs `central_change_detector`), optional Slack plugin toggle (`false` in v1) |
| `skills/*.md` | Domain Admins | Declarative capability manifests + Markdown reasoning hints for sibling Workfront datasets ([`SKILL_MD_REFERENCE.md`](SKILL_MD_REFERENCE.md)) |

---

## 5. Bundle Operations with `panopockets-admin`

Use the `panopockets-admin` CLI (`panopockets/control_plane/cli.py`). Inspect exact flags for your installed version with `panopockets-admin --help`.

### 5.1 Bootstrap Key Hierarchy (One-Time per Environment)
1. Generate separate Ed25519 keypairs for `root`, `targets`, and `timestamp` roles in isolated directories (never bundle private keys inside `control_plane_bundle/` or commit them to git!).
2. Keep `root` private key(s) strictly offline after emitting `root.json` v1.
3. Deliver public `root.json` to MDM bootstrap (§9).

### 5.2 Publish & Promote a New Bundle
1. Validate all YAML/Skill manifests in CI:
   - Schema-check `policy.yaml`, `deepagent.yaml`, `automation_auth.yaml`, `connectors.yaml`.
   - Parse every `skills/*.md` via `panopockets/common/skill_parser.py` (ensuring zero forbidden host/scope claims in Markdown bodies).
2. Confirm `bundle_version` is strictly greater than the latest published version (`N + 1`).
3. Confirm `min_daemon_version` matches the oldest daemon version allowed to consume this policy.
4. Build and sign `manifest.json` using the **Targets** key and `timestamp.json` using the **Timestamp** key (`issued_at = now UTC`, `expires_at = now + 72h` grace window, refreshed automatically every 12h–24h).
5. Verify offline before upload:
   - Check root chain, threshold signatures, `tenant_id`, `environment`, monotonic `bundle_version`, exact file hashes, and zero extra files.
6. Upload atomically to the Control Plane origin (publish file blobs first, then `manifest.json`, and **`timestamp.json` last** so clients never observe a timestamp pointing to an incomplete upload).
7. **Environment Promotion Rule:** Never copy a `sandbox` or `staging` signed manifest directly to `prod` — re-sign with the `prod` keys, `tenant_id`, and `environment: "prod"` after diffing all `allowed_hosts` and DLP changes.

---

## 6. Key Rotation & Emergency Revocation Runbooks

### 6.1 Routine Targets or Timestamp Key Rotation (Zero Downtime)
1. Generate new Ed25519 keypair (e.g., `targets-key-2027-q1`).
2. Using the offline Root key(s), publish **`root.json` version `N + 1`**:
   - Add the new public key under `keys`.
   - **Temporarily retain** the outgoing key in `roles.<role>.key_ids` during the transition window so already-published manifests validate on lagging clients (optional overlap), **OR** sign a fresh bundle with the new key immediately and swap atomically.
   - Sign `root.json` v`N+1` with **both** the current threshold of Root keys.
3. Publish `manifest.json` (signed by new Targets key) with incremented `bundle_version` + refreshed `timestamp.json`.
4. After fleet convergence (verify telemetry reports `root_version == N + 1`), publish `root.json` v`N + 2` removing the retired key from `roles.<role>.key_ids` (and optionally listing it in `revoked_key_ids`).

### 6.2 Routine Root Key Rotation (Preventing Fleet Bricking)
1. Generate new Root keypair(s).
2. Publish `root.json` v`N + 1` containing both old and new Root keys, signed by **both** the **old Root threshold** (so existing daemons trust it!) **and** the **new Root threshold** (proving possession).
3. Wait until fleet telemetry shows all active devices have persisted `root_version >= N + 1` (update MDM bootstrap `root.json` simultaneously so newly imaged laptops skip straight to v`N + 1`).
4. Publish `root.json` v`N + 2` removing the old Root key(s), signed by the new Root threshold.

### 6.3 Emergency Key Revocation (Compromised Key Incident)

> [!CAUTION]
> **Severity-1 Playbook.** Execute immediately if a private signing key is leaked or unauthorized bundle modification is suspected.

| Compromised Key | Immediate Containment Steps |
|---|---|
| **Timestamp Key** | 1. Offline Root signs `root.json` v`N+1` adding new Timestamp key and listing compromised ID in `revoked_key_ids`.<br>2. Immediately issue fresh `timestamp.json` with new key and **incremented `bundle_version`**. |
| **Targets / Release Key** | 1. Freeze automated publishing.<br>2. Audit all bundles signed since last known-good commit.<br>3. Offline Root signs `root.json` v`N+1` revoking compromised Targets key and authorizing replacement key.<br>4. Rebuild clean bundle from reviewed git tag, sign with **new Targets key** at **`bundle_version` higher than any attacker-published version**, publish new `manifest.json` + `timestamp.json`. |
| **Root Key** | 1. If threshold is 2-of-3 and only 1 key is compromised: remaining 2 offline Root custodians sign `root.json` v`N+1` revoking the leaked key and adding a replacement.<br>2. If Root quorum itself is compromised: rotate Root via **MDM-pushed signed bootstrap replacement** + emergency daemon release. |

---

## 7. Daemon Verification, Atomic Activation & Offline Grace Lease

### 7.1 Strict Verification Pipeline (`panopockets/daemon/bundle_manager.py`)
1. Download `root.json` (if version > local `root_version`), `timestamp.json`, `manifest.json`, and listed files into an isolated **staging directory** (never overwrite active state in place).
2. Verify **root chain** sequentially (`root_version = v+1, v+2, ...`), checking previous root threshold signatures and rejecting any revoked key IDs.
3. Verify `timestamp.json` signature against active `timestamp` role, check `issued_at <= now + clock_skew_tolerance`, check `now <= expires_at`, and check `tenant_id` & `environment` match MDM-pinned values.
4. Verify **`bundle_version >= current_verified_version`** (strict rollback rejection; equal version allowed only if `manifest_sha256` matches identical current active manifest).
5. Verify `daemon_version >= manifest.min_daemon_version` (SemVer floor).
6. Verify `manifest.json` signature against active `targets` role and match `sha256(manifest.json) == timestamp.manifest_sha256`.
7. Verify **exact file set** in staging dir: every file in `manifest.files` exists with matching `size_bytes` and `sha256`, and **zero unexpected extra files** exist.
8. Verify pinned Work IQ artifact digest against locally installed vendored package digest.
9. Atomically swap the active in-memory bundle reference and persist the new verified `bundle_version` & `root_version` state. *(The daemon does **not** waste CPU doing 5-minute disk re-hash theater against already-loaded memory state; it re-fetches on schedule and startup.)*

### 7.2 Offline Grace Lease & Read-Only Degradation

| Lease State | Trigger | Allowed Capabilities | Blocked Capabilities |
|---|---|---|---|
| **Active Verified** | `now <= timestamp.expires_at` (freshness target: **24h**; recommended lease: **72h**) | Full assistant: Workfront polling, Copilot/Gateway turns, Work IQ proxy, local workspace reads, consented Main DeepAgent escalations | None beyond Admin policy |
| **Read-Only Offline Mode** | Control Plane unreachable beyond `expires_at` (or timestamp expired/revoked) | Unlock & view **locally cached encrypted data** (Workfront records, diffs, existing threads, `:memory:` FTS5 search) | **Zero LLM tool calls**, **zero mutations**, **zero Workfront/Work IQ egress**, **zero Main DeepAgent escalations** |
| **Recovery** | Control Plane reachable & fresh valid `timestamp.json` + `manifest.json` verified | Automatically transitions back to Active Verified on next poll/retry or user-triggered refresh | — |

The desktop tray (`desktop/tray.py`) displays `PP (RO)` and the UI displays an explicit **Read-Only Offline** banner with the expiry reason so employees never mistake degraded mode for a broken network or live data.

---

## 8. MDM Bootstrap & Managed Preferences

Deploy bootstrap settings via MDM so the daemon cannot be redirected to a rogue Control Plane URL on first boot.

### macOS (`com.panopockets.managed.plist` via Jamf / Kandji / Intune)
Target domain: `/Library/Managed Preferences/com.panopockets.managed.plist`

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>ControlPlaneURL</key>
  <string>https://panopockets-cp.corp.example/bundles/prod</string>
  <key>TenantID</key>
  <string>acme-corp-prod</string>
  <key>Environment</key>
  <string>prod</string>
  <key>BootstrapRootPath</key>
  <string>/Library/Application Support/PanoPockets/bootstrap/root.json</string>
  <key>CorpCABundlePath</key>
  <string>/Library/Application Support/EnterprisePKI/corp-root-ca.pem</string>
  <key>NoProxy</key>
  <string>127.0.0.1,localhost,::1</string>
</dict>
</plist>
```

### Windows (Intune / GPO Registry)
Key: `HKLM\SOFTWARE\Policies\PanoPockets`

| Value Name | Type | Example |
|---|---|---|
| `ControlPlaneURL` | `REG_SZ` | `https://panopockets-cp.corp.example/bundles/prod` |
| `TenantID` | `REG_SZ` | `acme-corp-prod` |
| `Environment` | `REG_SZ` | `prod` |
| `BootstrapRootPath` | `REG_SZ` | `C:\ProgramData\PanoPockets\bootstrap\root.json` |
| `CorpCABundlePath` | `REG_SZ` | `C:\ProgramData\EnterprisePKI\corp-root-ca.pem` |
| `NoProxy` | `REG_SZ` | `127.0.0.1,localhost,::1` |

### Linux (Configuration Management)
Drop root-owned, world-readable (`0644`) JSON at `/etc/panopockets/bootstrap.json` plus CA bundle env in `~/.config/panopockets/env`.

---

## 9. Monitoring, Alerting & Fault-Injection Testing

### Operational Alerts (Control Plane & SIEM)
- **Timestamp Expiry Warning:** Alert platform on-call if `timestamp.expires_at - now < 24h` (automated timestamp signer stalled).
- **Rollback Rejection Spike:** Alert InfoSec if >1% of active endpoints report `BUNDLE_ROLLBACK_REJECTED` (possible MITM, misconfigured CDN cache, or accidental version reset).
- **Tamper / Extra File Rejection:** Immediate alert on any `BUNDLE_INTEGRITY_FAILED` in production (stale CDN edge cache or active tampering).
- **Root Key Expiry:** Alert 90 days before `root.json.expires_at`.
- **Min Daemon Version Lag:** Track endpoints failing `MIN_DAEMON_VERSION_UNMET` before raising the floor.

### Local Fault-Injection Verification (`panopockets/control_plane/server.py`)
Before every release modifying bundle verification logic, verify all 5 chaos endpoints pass in `tests/unit/test_phase1_control_plane.py` and `tests/failure_sim/test_chaos_scenarios.py`:
1. **Tamper:** Flip 1 byte in `policy.yaml` → bundle rejected, previous active bundle retained.
2. **Rollback:** Serve `bundle_version - 1` → rejected unconditionally.
3. **Expiry:** Serve expired `timestamp.json` → daemon enters **Read-Only Offline Mode**.
4. **Revocation:** Serve bundle signed by revoked key ID → rejected.
5. **Extra File:** Inject unmanifested `evil.md` into staging tarball/dir → rejected.
