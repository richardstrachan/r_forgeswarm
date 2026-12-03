"""Regression tests for the v0.3 adversarial-audit blockers."""

from __future__ import annotations

import os
import sqlite3
import sys
import time
from pathlib import Path

import pytest
from starlette.testclient import TestClient

from forgeswarm import v3ops
from forgeswarm.clock import domain_clock
from forgeswarm.server import create_server
from forgeswarm.steering import configure_token
from forgeswarm.store import Store, StoreError
from forgeswarm.tools.checks import _execute
from forgeswarm.v3 import PROPOSAL_TTL_SECONDS, blob_path


def _proposal_state(db: Path, proposal_id: int) -> tuple[str, str]:
    conn = sqlite3.connect(db)
    try:
        status = conn.execute(
            "SELECT status FROM proposals WHERE id=?", (proposal_id,)
        ).fetchone()[0]
        tier = conn.execute(
            "SELECT tier FROM donors WHERE agent_id='donor-a'"
        ).fetchone()[0]
    finally:
        conn.close()
    return status, tier


def _open_pair(store: Store, project_id: int) -> dict:
    """Two donors, one yes vote, proposal still open (no early pass)."""
    donor_a = store.register_donor("donor-a")
    store.register_donor("donor-b")
    proposal = store.create_proposal(
        project_id,
        "donor-a",
        "set_tier",
        {"agent_id": "donor-a", "tier": "tier2"},
    )
    voted = store.cast_vote(proposal["id"], "donor-a", donor_a["secret"], "yes")
    assert voted["status"] == "open"
    assert voted["yes_weight"] == 1
    return {"proposal": proposal, "donor_a": donor_a}


def test_expired_vote_commits_closure_before_rejection(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("FORGESWARM_TEST_MODE", "1")
    store = Store(tmp_path / "expiry.db")
    project = store.create_project("expiry")
    bundle = _open_pair(store, project.id)
    proposal_id = bundle["proposal"]["id"]
    domain_clock.advance(PROPOSAL_TTL_SECONDS)
    with pytest.raises(StoreError, match="ALREADY_VOTED"):
        store.cast_vote(proposal_id, "donor-a", bundle["donor_a"]["secret"], "no")
    row = store._conn.execute(
        "SELECT status, yes_weight FROM proposals WHERE id=?", (proposal_id,)
    ).fetchone()
    assert row["status"] == "passed"
    assert row["yes_weight"] == 1
    assert store.get_donor("donor-a")["tier"] == "tier2"
    store.close()


def test_veto_of_expired_open_proposal_sticks(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("FORGESWARM_TEST_MODE", "1")
    store = Store(tmp_path / "veto.db")
    project = store.create_project("veto")
    bundle = _open_pair(store, project.id)
    proposal_id = bundle["proposal"]["id"]
    domain_clock.advance(PROPOSAL_TTL_SECONDS)
    vetoed = v3ops.veto_proposal(store, proposal_id)
    assert vetoed["status"] == "vetoed"
    assert vetoed["yes_weight"] == 1
    listed = v3ops.list_proposals(store, project.id)
    assert listed[0]["status"] == "vetoed"
    assert store.get_donor("donor-a")["tier"] == "tier0"
    store.close()


def test_electorate_snapshot_is_project_scoped_and_frozen(tmp_path: Path):
    """Donors from before the project stay out; later donors are not eligible.

    ``acceptance/v0.3/test_c_steering.py`` requires a second project's
    electorate_weight to be 2, so donors registered for an earlier project are
    not copied in. Donors created after the proposal are NOT_ELIGIBLE, and a
    later tier change does not rewrite the frozen weight.
    """
    store = Store(tmp_path / "elect.db")
    standing = store.register_donor("standing")
    project = store.create_project("mission")
    local = store.register_donor("local")
    proposal = store.create_proposal(project.id, "local", "note", {"text": "hi"})
    assert {row["agent_id"] for row in proposal["electorate"]} == {"local"}
    v3ops.set_donor_tier(store, "local", "tier2")
    late = store.register_donor("late")
    with pytest.raises(StoreError, match="NOT_ELIGIBLE"):
        store.cast_vote(proposal["id"], "late", late["secret"], "yes")
    with pytest.raises(StoreError, match="NOT_ELIGIBLE"):
        store.cast_vote(proposal["id"], "standing", standing["secret"], "yes")
    voted = store.cast_vote(proposal["id"], "local", local["secret"], "yes")
    assert voted["weight"] == 1
    assert voted["status"] == "passed"
    assert store.get_donor("local")["tier"] == "tier2"
    store.close()


def test_symlink_blob_dir_is_rejected(tmp_path: Path):
    if os.name != "posix":
        pytest.skip("symlink directories")
    outside = tmp_path / "outside"
    outside.mkdir()
    blobs = tmp_path / "blobs"
    blobs.symlink_to(outside, target_is_directory=True)
    store = Store(tmp_path / "sym.db")
    project = store.create_project("blobs")
    with pytest.raises(StoreError, match="symlink"):
        store.artifact_put(project.id, "a.txt", b"hello", "impl")
    assert list(outside.iterdir()) == []
    store.close()


def test_corrupt_blob_is_detected_and_replaced(tmp_path: Path):
    store = Store(tmp_path / "blob.db")
    project = store.create_project("blobs")
    payload = b"alpha\nbeta\n"
    stored = store.artifact_put(project.id, "a.txt", payload, "impl")
    path = blob_path(store.db_path, stored["sha256"])
    inode = path.stat().st_ino
    again = store.artifact_put(project.id, "b.txt", payload, "impl")
    assert again["deduped"] is True
    assert path.stat().st_ino == inode
    assert path.read_bytes() == payload
    path.chmod(0o644)
    path.write_bytes(b"tampered\n")
    with pytest.raises(StoreError, match="ARTIFACT_SHA_MISMATCH"):
        v3ops.artifact_get(store, stored["sha256"])
    repaired = store.artifact_put(project.id, "c.txt", payload, "impl")
    assert repaired["sha256"] == stored["sha256"]
    assert path.read_bytes() == payload
    assert path.stat().st_mode & 0o777 == 0o444
    fetched = v3ops.artifact_get(store, stored["sha256"])
    assert fetched["size"] == len(payload)
    store.close()


def test_token_cap_rejects_non_utf8(tmp_path: Path):
    store = Store(tmp_path / "tok.db")
    project = store.create_project("tokens")
    store.register_donor("capped", token_cap=10)
    store.register_donor("open")
    with pytest.raises(StoreError, match="ARTIFACT_BINARY"):
        store.artifact_put(project.id, "bad.bin", b"\xff\xfe", "capped")
    assert store.get_donor("capped")["tokens_used"] == 0
    assert store.get_donor("capped")["bytes_used"] == 0
    fitted = store.artifact_put(project.id, "ok.txt", b"hello", "capped")
    assert fitted["id"]
    assert store.get_donor("capped")["tokens_used"] == 1
    binary = store.artifact_put(project.id, "free.bin", b"\xff\xfe", "open")
    assert binary["sha256"]
    store.close()


def test_cross_origin_get_does_not_finalize_proposal(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("FORGESWARM_TEST_MODE", "1")
    db = tmp_path / "csrf.db"
    store = Store(db)
    project = store.create_project("csrf")
    bundle = _open_pair(store, project.id)
    proposal_id = bundle["proposal"]["id"]
    domain_clock.advance(PROPOSAL_TTL_SECONDS)
    store.close()
    configure_token("steward-token")
    try:
        mcp = create_server(db_path=db)
        app = mcp.streamable_http_app()
        with TestClient(app) as client:
            denied = client.get(
                "/api/state",
                headers={"Origin": "http://evil.example", "Host": "testserver"},
            )
            assert denied.status_code == 403
            assert denied.json()["code"] == "CSRF_ORIGIN"
            page = client.get(
                "/",
                headers={"Origin": "http://evil.example", "Host": "testserver"},
            )
            assert page.status_code == 403
            listed = client.get(
                "/steer/proposals",
                params={"project_id": project.id},
                headers={
                    "Origin": "http://evil.example",
                    "Host": "testserver",
                    "Authorization": "Bearer steward-token",
                },
            )
            assert listed.status_code == 403
            status, tier = _proposal_state(db, proposal_id)
            assert status == "open"
            assert tier == "tier0"
            allowed = client.get("/api/state")
            assert allowed.status_code == 200
            status, tier = _proposal_state(db, proposal_id)
            assert status == "passed"
            assert tier == "tier2"
    finally:
        configure_token(None)
        import forgeswarm.steering as steering

        steering._token_configured = False
        steering._configured_token = None


def test_run_checks_timeout_kills_grandchildren(tmp_path: Path):
    marker = tmp_path / "grandchild.txt"
    child = tmp_path / "child.py"
    parent = tmp_path / "parent.py"
    child.write_text(
        "import time\n"
        "from pathlib import Path\n"
        "time.sleep(2)\n"
        f"Path({str(marker)!r}).write_text('alive', encoding='utf-8')\n",
        encoding="utf-8",
    )
    parent.write_text(
        "import subprocess, sys, time\n"
        f"subprocess.Popen([sys.executable, {str(child)!r}])\n"
        "time.sleep(30)\n",
        encoding="utf-8",
    )
    code, _stdout, stderr, _duration = _execute(
        [sys.executable, str(parent)], tmp_path, timeout_seconds=1
    )
    assert code == -1
    assert "Timed out" in stderr
    time.sleep(3)
    assert not marker.exists()
