"""Phase 2 tests: encrypted user vaults, WAL concurrency, AAD swaps, :memory: FTS5, VFS, canary scan."""

from __future__ import annotations

import asyncio
import hashlib
import sqlite3
import stat
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import TypedDict

import pytest
from cryptography.exceptions import InvalidTag
from langgraph.graph import END, START, StateGraph

from panopockets.common.crypto import compute_opaque_principal_id
from panopockets.common.models import (
    AuditEvent,
    AuditOutcome,
    ConditionLevel,
    DatasetDiff,
    DiffOperation,
    Principal,
    SyncTier,
    WorkfrontEntityType,
    WorkfrontRecord,
    WorkfrontStatusMeta,
)
from panopockets.daemon.storage import (
    EncryptedMemoryBackend,
    EphemeralFTSIndex,
    FTSClosedError,
    InMemoryKeyStore,
    InsecureVaultPathError,
    KeyEvictedError,
    OSKeyringKeyStore,
    StaleGenerationError,
    UserVaultManager,
    VaultLockedError,
    VFSPermissionError,
)
from panopockets.ports import AuditSink, KeyStoreProvider


def _sha256_fake(seed: str) -> str:
    return hashlib.sha256(seed.encode()).hexdigest()


def _make_principal(
    keystore: InMemoryKeyStore,
    email: str,
    subject_oid: str,
    display_name: str,
) -> Principal:
    salt = keystore.get_or_create_install_salt("panopockets-vault")
    issuer = "https://auth.acme-synth.example"
    tenant_id = "tenant-acme-synth"
    opaque = compute_opaque_principal_id(salt, issuer, tenant_id, subject_oid)
    return Principal(
        issuer=issuer,
        tenant_id=tenant_id,
        subject_oid=subject_oid,
        opaque_id=opaque,
        display_name=display_name,
        email=email,
    )


def _make_record(
    principal_id: str,
    dataset_id: str,
    record_id: str,
    name: str,
    *,
    description: str = "",
    de_note: str = "",
    status: str = "CUR",
    label: str = "Current",
    condition: ConditionLevel = ConditionLevel.ON_TARGET,
) -> WorkfrontRecord:
    now = datetime(2026, 12, 20, 10, 0, tzinfo=UTC)
    return WorkfrontRecord(
        record_id=record_id,
        dataset_id=dataset_id,
        entity_type=WorkfrontEntityType.TASK,
        principal_id=principal_id,
        name=name,
        ref_number=f"REF-{record_id}",
        status=status,
        status_meta=WorkfrontStatusMeta(
            code=status,
            label=label,
            equates_with="CUR",
            color_token="positive",
        ),
        condition=condition,
        percent_complete=50.0,
        planned_completion_date=now + timedelta(days=2),
        owner_name="Alex Rivera",
        last_update_date=now,
        custom_de_fields={"DE:blockerNote": de_note} if de_note else {},
        projected_hash=_sha256_fake(f"{principal_id}|{dataset_id}|{record_id}|{name}|{description}"),
        raw_projected={"ID": record_id, "name": name, "description": description},
    )


class _FakeKeyringBackend:
    def __init__(self) -> None:
        self._store: dict[tuple[str, str], str] = {}

    def get_password(self, service: str, username: str) -> str | None:
        return self._store.get((service, username))

    def set_password(self, service: str, username: str, password: str) -> None:
        self._store[(service, username)] = password

    def delete_password(self, service: str, username: str) -> None:
        self._store.pop((service, username), None)


def _scan_dir_for_canaries(root: Path, canaries: list[str]) -> list[tuple[str, str]]:
    hits: list[tuple[str, str]] = []
    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        raw = path.read_bytes()
        for canary in canaries:
            if canary.encode("utf-8") in raw or canary.encode("utf-16-le") in raw:
                hits.append((str(path), canary))
    return hits


# ---------------------------------------------------------------------------
# KeyStoreProvider & OS Keyring
# ---------------------------------------------------------------------------


def test_keystore_ports_and_single_32b_keyring_entry() -> None:
    fake_backend = _FakeKeyringBackend()
    os_ks = OSKeyringKeyStore(service_prefix="panopockets-dev", keyring_backend=fake_backend)
    mem_ks = InMemoryKeyStore()
    assert isinstance(os_ks, KeyStoreProvider)
    assert isinstance(mem_ks, KeyStoreProvider)

    master = os_ks.get_or_create_master_key("vault:abc")
    assert len(master) == 32
    assert os_ks.get_or_create_master_key("vault:abc") == master
    # Stored secret is strictly 44-char base64 of a single 32-byte key.
    stored_val = fake_backend.get_password("panopockets-dev:vault:abc", "master_key_v1")
    assert stored_val is not None and len(stored_val) == 44

    os_ks.delete_master_key("vault:abc")
    assert os_ks.get_master_key("vault:abc") is None

    salt = os_ks.get_or_create_install_salt("vault")
    assert len(salt) == 32
    assert os_ks.get_or_create_install_salt("vault") == salt


# ---------------------------------------------------------------------------
# Multi-User Partition Isolation, Permissions, Cloud Rejection, Generation Fence
# ---------------------------------------------------------------------------


async def test_multi_user_isolation_permissions_and_session_generation(tmp_path: Path) -> None:
    ks = InMemoryKeyStore()
    alex = _make_principal(ks, "alex.rivera@acme-synth.example", "oid-alex-001", "Alex Rivera")
    priya = _make_principal(ks, "priya.nair@acme-synth.example", "oid-priya-002", "Priya Nair")

    # Cloud-synced path rejected.
    icloud_path = tmp_path / "Library" / "Mobile Documents" / "com~apple~CloudDocs" / "vault"
    with pytest.raises(InsecureVaultPathError):
        UserVaultManager(icloud_path, ks, enable_tmutil=False)

    mgr = UserVaultManager(tmp_path / "panopockets", ks, enable_tmutil=False)
    alex_vault = await mgr.unlock(alex)
    alex_gen = alex_vault.session_generation
    assert alex_gen == 1
    assert isinstance(alex_vault.audit, AuditSink)

    # Vault dir uses opaque hex ID (never email) with 0700 perms and .metadata_never_index.
    assert "alex" not in alex_vault.vault_dir.name
    assert alex_vault.vault_dir.name == alex.opaque_id
    mode = stat.S_IMODE(alex_vault.vault_dir.stat().st_mode)
    assert mode == 0o700
    assert (alex_vault.vault_dir / ".metadata_never_index").is_file()

    # Write Alex's private record.
    alex_rec = _make_record(alex.opaque_id, "workfront_tasks", "TASK-ALEX-1", "Alex Secret Task")
    await alex_vault.db.upsert_record(alex_rec, session_generation=alex_gen)
    alex_vault.fts.upsert_record(alex_rec)
    alex_vault.vfs.upsert_dataset_record(alex_rec)

    # Cross-principal record write into Alex's vault rejected.
    priya_rec = _make_record(priya.opaque_id, "workfront_tasks", "TASK-PRIYA-1", "Priya Private")
    with pytest.raises(ValueError, match="Cross-principal"):
        await alex_vault.db.upsert_record(priya_rec, session_generation=alex_gen)

    # Zero on-disk FTS5 tables.
    sqlite_objs = await alex_vault.db.list_sqlite_objects()
    for _obj_type, obj_name in sqlite_objs:
        assert "fts" not in obj_name.lower()

    # Switch to Priya -> generation increments; Alex's old subkeys/FTS/VFS wiped; stale write fails.
    priya_vault = await mgr.switch_user(priya)
    assert priya_vault.session_generation > alex_gen
    assert priya_vault.vault_dir != alex_vault.vault_dir

    with pytest.raises(KeyEvictedError):
        _ = alex_vault.subkeys.k_records
    with pytest.raises(FTSClosedError):
        alex_vault.fts.search("Alex")
    assert alex_vault.vfs.ls("/datasets") == []

    # Stale generation write into Priya's vault AND old Alex vault rejected.
    with pytest.raises(StaleGenerationError):
        await priya_vault.db.upsert_record(priya_rec, session_generation=alex_gen)
    with pytest.raises(StaleGenerationError):
        await alex_vault.db.upsert_record(alex_rec, session_generation=alex_gen)

    # Priya sees zero of Alex's data.
    assert await priya_vault.db.count_records() == 0
    assert priya_vault.fts.search("Alex") == []

    await priya_vault.db.upsert_record(priya_rec, session_generation=priya_vault.session_generation)
    assert await priya_vault.db.count_records() == 1

    # Lock wipes active state cleanly.
    await mgr.lock()
    with pytest.raises(VaultLockedError):
        mgr.get_active_vault()
    with pytest.raises(KeyEvictedError):
        _ = priya_vault.subkeys.k_records

    # Re-unlock Alex -> Alex's record rehydrates intact and Priya's is absent.
    alex_reopened = await mgr.unlock(alex)
    assert alex_reopened.session_generation > priya_vault.session_generation
    assert await alex_reopened.db.count_records() == 1
    hits = alex_reopened.fts.search("Secret Task")
    assert [h.record_id for h in hits] == ["TASK-ALEX-1"]
    assert alex_reopened.fts.search("Priya") == []
    await mgr.lock()


# ---------------------------------------------------------------------------
# Concurrent WAL Writer + Reader Pool Stability (Lanes 3 & 4)
# ---------------------------------------------------------------------------


async def test_concurrent_wal_writes_and_reads_no_locking_errors(tmp_path: Path) -> None:
    ks = InMemoryKeyStore()
    alex = _make_principal(ks, "alex.rivera@acme-synth.example", "oid-alex-wal", "Alex Rivera")
    mgr = UserVaultManager(tmp_path / "wal", ks, enable_tmutil=False)
    vault = await mgr.unlock(alex, read_pool_size=4)
    gen = vault.session_generation

    async def writer_task(worker_idx: int) -> None:
        for item_idx in range(15):
            rid = f"TASK-{worker_idx}-{item_idx}"
            rec = _make_record(alex.opaque_id, "workfront_tasks", rid, f"Task {worker_idx} {item_idx}")
            await vault.db.upsert_record(rec, session_generation=gen)
            await vault.audit.record(
                AuditEvent(
                    event_id=f"evt-{worker_idx}-{item_idx}",
                    timestamp=datetime.now(UTC),
                    principal_id=alex.opaque_id,
                    session_generation=gen,
                    category="sync",
                    action="upsert",
                    outcome=AuditOutcome.INFO,
                    resource_id=rid,
                    metadata={"access_token": "MUST_BE_REDACTED"},
                )
            )

    async def reader_task() -> int:
        seen_max = 0
        for _ in range(25):
            cnt = await vault.db.count_records("workfront_tasks")
            seen_max = max(seen_max, cnt)
            await asyncio.sleep(0.001)
        return seen_max

    results = await asyncio.gather(
        writer_task(0),
        writer_task(1),
        writer_task(2),
        reader_task(),
        reader_task(),
    )
    assert results[3] >= 0
    assert await vault.db.count_records("workfront_tasks") == 45
    events = await vault.audit.query(principal_id=alex.opaque_id, category="sync", limit=5)
    assert len(events) == 5
    assert events[0].metadata["access_token"] == "<redacted>"
    await mgr.lock()


# ---------------------------------------------------------------------------
# AAD Cross-Row & Cross-User Ciphertext Swap Rejection
# ---------------------------------------------------------------------------


async def test_aad_rejects_cross_row_and_cross_user_ciphertext_swap(tmp_path: Path) -> None:
    ks = InMemoryKeyStore()
    alex = _make_principal(ks, "alex.rivera@acme-synth.example", "oid-alex-aad", "Alex")
    priya = _make_principal(ks, "priya.nair@acme-synth.example", "oid-priya-aad", "Priya")
    mgr = UserVaultManager(tmp_path / "aad", ks, enable_tmutil=False)

    # Seed Alex with two records.
    av = await mgr.unlock(alex)
    r1 = _make_record(alex.opaque_id, "workfront_tasks", "TASK-1", "Record One")
    r2 = _make_record(alex.opaque_id, "workfront_tasks", "TASK-2", "Record Two")
    await av.db.upsert_records_batch([r1, r2], session_generation=av.session_generation)
    alex_db_path = av.db_path
    await mgr.lock()

    # Read raw encrypted columns from Alex's DB and swap r1 ciphertext+nonce into r2's row.
    raw_conn = sqlite3.connect(str(alex_db_path))
    rows = raw_conn.execute(
        "SELECT row_id, dataset_key, schema_version, updated_at_epoch, nonce, ciphertext, aad_sha256 "
        "FROM dataset_records ORDER BY row_id;"
    ).fetchall()
    assert len(rows) == 2
    row_a, row_b = rows[0], rows[1]
    raw_conn.execute(
        "UPDATE dataset_records SET nonce = ?, ciphertext = ? WHERE row_id = ?;",
        (row_a[4], row_a[5], row_b[0]),
    )
    raw_conn.commit()
    raw_conn.close()

    # Decrypting Alex's DB fails with InvalidTag on cross-row swap!
    with pytest.raises(InvalidTag):
        await mgr.unlock(alex, hydrate_fts=True)

    # Now copy row_a verbatim (same row_id, nonce, ciphertext) into Priya's vault -> fails with InvalidTag!
    pv = await mgr.unlock(priya, hydrate_fts=False)
    priya_db_path = pv.db_path
    await mgr.lock()

    priya_conn = sqlite3.connect(str(priya_db_path))
    priya_conn.execute(
        """
        INSERT INTO dataset_records (
            row_id, dataset_key, schema_version, updated_at_epoch,
            nonce, ciphertext, aad_sha256
        ) VALUES (?, ?, ?, ?, ?, ?, ?);
        """,
        row_a,
    )
    priya_conn.commit()
    priya_conn.close()

    with pytest.raises(InvalidTag):
        await mgr.unlock(priya, hydrate_fts=True)


# ---------------------------------------------------------------------------
# Ephemeral :memory: FTS5 Hydration (<1000ms for 1000 rows), Tombstone, Wipe
# ---------------------------------------------------------------------------


def test_ephemeral_fts5_hydration_speed_special_chars_and_tombstone() -> None:
    fts = EphemeralFTSIndex()
    records = [
        _make_record(
            "a" * 24,
            "workfront_tasks",
            f"TASK-{i}",
            f"Project Alpha Milestone {i}" if i % 10 == 0 else f"Routine Work Item {i}",
            description="Investigate API-gateway:timeout *spike* \"urgent\"",
        )
        for i in range(1000)
    ]
    start = time.perf_counter()
    count = fts.hydrate_records(records)
    elapsed_ms = (time.perf_counter() - start) * 1000.0
    assert count == 1000
    assert elapsed_ms < 1000.0, f"FTS5 hydration too slow: {elapsed_ms:.1f}ms"

    # Special chars in query must not throw syntax error.
    hits = fts.search('API-gateway:timeout *spike* "urgent"', limit=5)
    assert len(hits) == 5

    # Tombstone purge removes record immediately.
    assert fts.tombstone_purge("workfront_tasks", "TASK-0") is True
    assert fts.count() == 999
    assert fts.search("Milestone 0") == []

    # Close & wipe renders index permanently unusable.
    fts.close_and_wipe()
    assert fts.is_open is False
    with pytest.raises(FTSClosedError):
        fts.count()


# ---------------------------------------------------------------------------
# EncryptedMemoryBackend Read-Only /datasets/ Enforcement & Traversal Blocks
# ---------------------------------------------------------------------------


def test_encrypted_vfs_ro_datasets_and_memory_rw() -> None:
    vfs = EncryptedMemoryBackend()
    rec = _make_record("a" * 24, "workfront_projects", "PROJ-42", "Apollo Modernization")
    vfs.upsert_dataset_record(rec)

    top = vfs.ls("/")
    assert [e.path for e in top] == ["/datasets", "/memory"]
    assert vfs.read("/datasets/workfront_projects/PROJ-42.json").find("Apollo Modernization") != -1

    # grep & glob (matches both normalized `name` and `raw_projected.name`)
    matches = vfs.grep("Apollo", path_prefix="/datasets")
    assert len(matches) >= 1
    assert all(m.path == "/datasets/workfront_projects/PROJ-42.json" for m in matches)
    assert vfs.glob("*.json", path_prefix="/datasets") == ["/datasets/workfront_projects/PROJ-42.json"]

    # Strictly read-only /datasets/.
    with pytest.raises(VFSPermissionError):
        vfs.write("/datasets/workfront_projects/PROJ-42.json", "overwrite")
    with pytest.raises(VFSPermissionError):
        vfs.edit("/datasets/workfront_projects/PROJ-42.json", "Apollo", "Evil")
    with pytest.raises(VFSPermissionError):
        vfs.delete("/datasets/workfront_projects/PROJ-42.json")

    # Outside namespaces & path traversal forbidden.
    for bad in ("/etc/passwd", "/datasets/../secret", "/memory/../../SOUL.md", "relative/path"):
        with pytest.raises(VFSPermissionError):
            vfs.read(bad)

    # /memory/*.md writable, editable, deletable.
    vfs.write("/memory/notes.md", "Remember Q4 freeze", metadata={"source": "user"})
    assert vfs.read("/memory/notes.md") == "Remember Q4 freeze"
    vfs.edit("/memory/notes.md", "Q4", "Q1")
    assert "Q1 freeze" in vfs.read("/memory/notes.md")
    assert vfs.delete("/memory/notes.md") is True

    # Internal tombstone hook removes dataset entry.
    assert vfs.remove_dataset_record("workfront_projects", "PROJ-42") is True
    assert vfs.ls("/datasets/workfront_projects") == []

    vfs.wipe()
    assert vfs.ls("/memory") == []


# ---------------------------------------------------------------------------
# LangGraph EncryptedSqliteSaver Roundtrip + Early Forensic Canary Disk Scan
# ---------------------------------------------------------------------------


async def test_early_forensic_canary_zero_plaintext_hits(tmp_path: Path) -> None:
    ks = InMemoryKeyStore()
    alex = _make_principal(ks, "alex.rivera@acme-synth.example", "oid-alex-canary", "Alex Rivera")
    vault_root = tmp_path / "panopockets"
    mgr = UserVaultManager(vault_root, ks, enable_tmutil=False)
    vault = await mgr.unlock(alex)
    gen = vault.session_generation

    canary_rec_id = "PANOPOCKETS_CANARY_RID_1A2B"
    canary_wf = "PANOPOCKETS_CANARY_WF_9F2A"
    canary_diff = "PANOPOCKETS_CANARY_DIFF_3C4D"
    canary_mem = "PANOPOCKETS_CANARY_MEM_5E6F"
    canary_cp = "PANOPOCKETS_CANARY_CP_7G8H"
    canary_thread = "PANOPOCKETS_CANARY_THR_2J4K"
    canary_audit = "PANOPOCKETS_CANARY_AUD_8L9M"
    canary_cursor = "PANOPOCKETS_CANARY_CUR_6N7P"
    all_canaries = [
        canary_rec_id,
        canary_wf,
        canary_diff,
        canary_mem,
        canary_cp,
        canary_thread,
        canary_audit,
        canary_cursor,
        "alex.rivera@acme-synth.example",
    ]

    rec = _make_record(
        alex.opaque_id,
        "workfront_tasks",
        canary_rec_id,
        f"Launch {canary_wf}",
        description=f"Sensitive description {canary_wf}",
        de_note=f"Blocker {canary_wf}",
    )
    await vault.db.upsert_record(rec, session_generation=gen)
    vault.fts.upsert_record(rec)
    vault.vfs.upsert_dataset_record(rec)

    await vault.db.append_diff(
        DatasetDiff(
            diff_id="diff-1",
            dataset_id="workfront_tasks",
            entity_type=WorkfrontEntityType.TASK,
            record_id=canary_rec_id,
            principal_id=alex.opaque_id,
            operation=DiffOperation.UPDATED,
            sync_tier=SyncTier.T1_HOT,
            detected_at=datetime.now(UTC),
            summary=f"Changed {canary_diff}",
        ),
        session_generation=gen,
    )
    await vault.db.put_memory(
        canary_mem,
        f"User preference {canary_mem}",
        metadata={"note": canary_mem},
        session_generation=gen,
    )
    await vault.db.set_sync_cursor(
        "workfront_tasks",
        {"cursor_token": canary_cursor},
        session_generation=gen,
    )
    await vault.audit.record(
        AuditEvent(
            event_id="audit-canary-1",
            timestamp=datetime.now(UTC),
            principal_id=alex.opaque_id,
            session_generation=gen,
            category="escalation",
            action="preview",
            outcome=AuditOutcome.ALLOW,
            resource_id=canary_audit,
            metadata={"summary": canary_audit},
        )
    )

    # Real LangGraph StateGraph run persisted via EncryptedSqliteSaver!
    class _GraphState(TypedDict):
        text: str

    def _node(state: _GraphState) -> _GraphState:
        return {"text": f"{state['text']}|processed:{canary_cp}"}

    builder = StateGraph(_GraphState)
    builder.add_node("step", _node)
    builder.add_edge(START, "step")
    builder.add_edge("step", END)
    graph = builder.compile(checkpointer=vault.checkpointer)

    config = {"configurable": {"thread_id": canary_thread}}
    out = await graph.ainvoke({"text": f"input:{canary_cp}"}, config=config)
    assert out["text"] == f"input:{canary_cp}|processed:{canary_cp}"

    # Verify round-trip read while unlocked.
    state = await graph.aget_state(config)
    assert state.values["text"] == f"input:{canary_cp}|processed:{canary_cp}"
    assert (await vault.db.get_sync_cursor("workfront_tasks")) == {"cursor_token": canary_cursor}
    assert (await vault.db.get_memory(canary_mem)) is not None

    # Scan WHILE UNLOCKED (checks live .sqlite, -wal, -shm).
    assert _scan_dir_for_canaries(vault_root, all_canaries) == []

    # Lock / sign out and scan again!
    await mgr.lock()
    assert _scan_dir_for_canaries(vault_root, all_canaries) == []
