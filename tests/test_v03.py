"""Focused v0.3 checks: chain, quotas, and cross-process races."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

from forgeswarm.store import Store, StoreError
from forgeswarm.v3 import GENESIS_HASH, LEDGER_HASH_FIELDS, chain_hash

_PUT_WORKER = """
import base64, sys
from pathlib import Path
from forgeswarm.store import Store, StoreError
db, project_id, name, raw = sys.argv[1:]
store = Store(Path(db))
try:
    row = store.artifact_put(int(project_id), name, base64.b64decode(raw), "donor-a")
    print("OK", row["bytes_charged"])
except StoreError as exc:
    print("ERR", exc)
finally:
    store.close()
"""


def test_ledger_chain_matches_canonical_json(tmp_path: Path):
    store = Store(tmp_path / "swarm.db")
    project = store.create_project("chain")
    store.register_donor("donor-a", capabilities=["build"])
    task = store.create_task(project.id, "slice", min_tier="tier0", required_caps=["build"])
    store.claim_task(task.id, "donor-a")
    store.artifact_put(project.id, "a.txt", b"alpha", "donor-a")
    ledger = store.get_ledger(project.id)
    prev = GENESIS_HASH
    for index, entry in enumerate(ledger["entries"], start=1):
        assert entry["seq"] == index
        assert entry["prev_hash"] == prev
        body = {key: entry[key] for key in LEDGER_HASH_FIELDS}
        assert entry["entry_hash"] == chain_hash(prev, body)
        prev = entry["entry_hash"]
    assert ledger["head"] == prev
    assert store.verify_ledger(project.id)["ok"] is True
    store.close()


def test_parallel_processes_respect_byte_cap(tmp_path: Path):
    db = tmp_path / "cap.db"
    store = Store(db)
    project = store.create_project("cap")
    store.register_donor("donor-a", byte_cap=100)
    store.close()
    script = tmp_path / "worker.py"
    script.write_text(_PUT_WORKER, encoding="utf-8")
    procs = []
    for index in range(8):
        raw = f"{index:02d}".encode() + b"y" * 38
        encoded = __import__("base64").b64encode(raw).decode()
        procs.append(
            subprocess.Popen(
                [sys.executable, str(script), str(db), str(project.id), f"p-{index}.bin", encoded],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
        )
    lines = []
    for proc in procs:
        out, err = proc.communicate(timeout=30)
        assert proc.returncode == 0, err
        lines.append(out.strip())
    wins = [line for line in lines if line.startswith("OK")]
    losses = [line for line in lines if "QUOTA_EXCEEDED" in line]
    assert len(wins) == 2, lines
    assert len(losses) == 6, lines
    check = Store(db)
    assert check.get_donor("donor-a")["bytes_used"] == 80
    check.close()


def test_immutable_vote_rejects_update(tmp_path: Path):
    store = Store(tmp_path / "vote.db")
    project = store.create_project("vote")
    created = store.register_donor("donor-a")
    proposal = store.create_proposal(
        project.id, "donor-a", "note", {"text": "once"}
    )
    store.cast_vote(proposal["id"], "donor-a", created["secret"], "yes")
    store.close()
    import sqlite3

    conn = sqlite3.connect(tmp_path / "vote.db")
    try:
        with pytest.raises(sqlite3.IntegrityError, match="immutable"):
            conn.execute("UPDATE votes SET weight=weight")
    finally:
        conn.close()


def test_ref_conflict_changes_nothing(tmp_path: Path):
    store = Store(tmp_path / "ref.db")
    project = store.create_project("refs")
    store.register_donor("donor-a")
    first = store.artifact_put(project.id, "a.txt", b"one", "donor-a")
    second = store.artifact_put(project.id, "b.txt", b"two", "donor-a")
    store.artifact_promote(project.id, "slice/main", first["id"], "donor-a")
    with pytest.raises(StoreError, match="REF_CONFLICT"):
        store.artifact_promote(project.id, "slice/main", second["id"], "donor-a")
    refs = store.artifact_refs(project.id)
    assert refs[0]["artifact_id"] == first["id"]
    store.close()
