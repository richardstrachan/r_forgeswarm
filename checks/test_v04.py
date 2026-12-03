"""Focused v0.4 checks: integer scores, probe grading, ledger gate, races."""

from __future__ import annotations

import threading
from pathlib import Path

import pytest

from forgeswarm import v4, v4ops
from forgeswarm.clock import domain_clock
from forgeswarm.store import Store
from forgeswarm.v4 import (
    ABANDON_PENALTY,
    COOLDOWN_SECONDS,
    gen_items,
    grade,
    item_scores,
    score_role,
)


def _event(kind, sample, weight, pen=0, tok=0, lat=0, tb=None, lb=None):
    return {
        "kind": kind,
        "sample": sample,
        "weight": weight,
        "penalty": pen,
        "tokens": tok,
        "latency_ms": lat,
        "tok_base": tb,
        "lat_base": lb,
    }


def test_golden_window_scores_379():
    events = [
        _event("check_pass", 1000, 2, lat=60000, lb=120000),
        _event("check_pass", 1000, 2, lat=240000, lb=120000),
        _event("check_fail", 0, 2, lat=120000, lb=120000),
        _event("review_approved", 1000, 3, tok=6000, lat=450000, tb=12000, lb=900000),
        _event("review_changes", 0, 3, tok=24000, lat=1800000, tb=12000, lb=900000),
        _event("probe", 667, 4, tok=1000, lat=15000, tb=2000, lb=30000),
        _event("abandon", 0, 0, pen=50),
        _event("retry", 0, 0, pen=20),
    ]
    assert score_role(events) == {
        "n": 6,
        "q": 604,
        "eff": 833,
        "raw": 649,
        "shrunk": 449,
        "penalty": 70,
        "score": 379,
    }


def test_decide_boundaries():
    assert v4.decide("tier0", 699, 6, True, 0, False, False) == ("tier0", "hold")
    assert v4.decide("tier0", 700, 6, True, 0, False, False) == ("tier1", "promote")
    assert v4.decide("tier0", 700, 6, True, 0, True, False) == ("tier0", "cooldown")
    assert v4.decide("tier1", 449, 6, True, 0, False, False) == ("tier0", "demote")
    assert v4.decide("tier1", 200, 6, True, 0, True, False) == ("tier0", "emergency_demote")
    assert v4.decide("tier1", 400, 6, True, 0, True, False) == ("tier1", "cooldown")
    assert v4.decide("tier1", 850, 20, True, 3, False, False) == ("tier2", "promote")
    assert v4.decide("tier2", 100, 20, True, 3, False, True) == ("tier2", "pinned")
    assert v4.pair_weight(0, False) == 3
    assert v4.pair_weight(1, True) == 1
    assert v4.pair_weight(3, False) == 0


def test_probe_grades_are_integer():
    items = gen_items("probe-golden", "implementer", 1)
    assert grade("implementer", items, [items[0]["expected"], "0", "0"]) == 333
    assert item_scores("implementer", items, [items[0]["expected"], "0", "0"]) == [1000, 0, 0]
    perfect = [item["expected"] for item in items]
    assert grade("implementer", items, perfect) == 1000
    assert not v4.answers_valid(["a", "b"])
    assert not v4.answers_valid(["a", "b", 3])
    assert not v4.answers_valid(["x" * 513, "b", "c"])
    assert v4.answers_valid(["1", "2", "3"])


def test_score_ledger_is_gated(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("FORGESWARM_TEST_MODE", "1")
    store = Store(tmp_path / "swarm.db")
    project = store.create_project("quiet")
    donor = store.register_donor("worker")
    task = store.create_task(project.id, "slice", role="implementer")
    store.claim_task(task.id, "worker")
    store.record_check(task.id, "python -c pass", 0, "", "", 0.05, latency_ms=50)
    quiet = store.get_ledger(project.id)
    assert [row["kind"] for row in quiet["entries"]] == ["task"]
    v4ops.set_routing(store, project.id, True)
    loud = store.create_task(project.id, "loud", role="implementer")
    store.claim_task(loud.id, "worker", lease_seconds=3600)
    before = store.get_ledger(project.id)
    store.record_check(loud.id, "python -c pass", 0, "", "", 0.05, latency_ms=50)
    after = store.get_ledger(project.id)
    extra = after["entries"][len(before["entries"]):]
    assert extra and all(row["kind"] == "score_event" and row["units"] == 0 for row in extra)
    assert after["total_units"] == before["total_units"]
    assert store.verify_ledger(project.id)["ok"] is True
    verified = v4ops.verify_scores(store)
    assert verified["ok"] is True
    assert donor["agent_id"] == "worker"
    events = store._conn.execute(
        "SELECT agent_id, kind FROM role_events WHERE agent_id='worker'"
    ).fetchall()
    assert events[0]["kind"] == "check_pass"
    store.close()


def test_probe_expiry_is_committed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("FORGESWARM_TEST_MODE", "1")
    store = Store(tmp_path / "probes.db")
    donor = store.register_donor("worker")
    opened = v4ops.start_probe(store, "worker", donor["secret"], "implementer")
    domain_clock.advance(v4.PROBE_TIMEOUT_SECONDS + 1)
    with pytest.raises(Exception, match="PROBE_EXPIRED"):
        v4ops.submit_probe(store, opened["probe_id"], "worker", donor["secret"], ["0", "0", "0"])
    view = v4ops.get_probe(store, opened["probe_id"])
    assert view["status"] == "expired"
    again = pytest.raises(Exception, match="PROBE_CLOSED")
    with again:
        v4ops.submit_probe(store, opened["probe_id"], "worker", donor["secret"], ["0", "0", "0"])
    count = store._conn.execute(
        "SELECT COUNT(*) AS n FROM role_events WHERE kind='probe'"
    ).fetchone()["n"]
    assert count == 1
    store.close()


def test_concurrent_probe_grades_once(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("FORGESWARM_TEST_MODE", "1")
    store = Store(tmp_path / "race.db")
    donor = store.register_donor("worker")
    opened = v4ops.start_probe(store, "worker", donor["secret"], "implementer")
    items = gen_items("worker", "implementer", 1)
    answers = [item["expected"] for item in items]
    errors: list[str] = []
    wins: list[dict] = []
    barrier = threading.Barrier(8)

    def race() -> None:
        barrier.wait()
        try:
            wins.append(
                v4ops.submit_probe(store, opened["probe_id"], "worker", donor["secret"], answers)
            )
        except Exception as exc:
            errors.append(str(exc))

    threads = [threading.Thread(target=race) for _ in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert len(wins) == 1, errors
    assert wins[0]["status"] == "graded"
    assert len(errors) == 7
    assert all("PROBE_CLOSED" in text for text in errors)
    count = store._conn.execute("SELECT COUNT(*) AS n FROM role_events").fetchone()["n"]
    assert count == 1
    store.close()


def test_concurrent_claims_are_distinct(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("FORGESWARM_TEST_MODE", "1")
    store = Store(tmp_path / "claims.db")
    project = store.create_project("race")
    donor = store.register_donor("worker")
    from forgeswarm import v3ops

    v3ops.set_donor_tier(store, "worker", "tier1")
    oracle = gen_items("worker", "implementer", 1)
    opened = v4ops.start_probe(store, "worker", donor["secret"], "implementer")
    graded = v4ops.submit_probe(
        store,
        opened["probe_id"],
        "worker",
        donor["secret"],
        [item["expected"] for item in oracle],
    )
    assert graded["passed"] is True
    for index in range(3):
        store.create_task(project.id, f"t{index}", role="implementer", priority=1)
    barrier = threading.Barrier(8)
    wins: list[int] = []
    errors: list[str] = []

    def race() -> None:
        barrier.wait()
        try:
            claimed = v4ops.claim_next_task(store, "worker", project.id, 900)
            wins.append(claimed["task"]["id"])
        except Exception as exc:
            errors.append(str(exc))

    threads = [threading.Thread(target=race) for _ in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert sorted(wins) == [1, 2, 3]
    assert len(errors) == 5
    assert all("NO_ELIGIBLE_TASK" in text for text in errors)
    ledger = store.get_ledger(project.id)
    assert len([row for row in ledger["entries"] if row["kind"] == "task"]) == 3
    assert store.verify_ledger(project.id)["ok"] is True
    store.close()


def test_pin_blocks_auto_demote(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("FORGESWARM_TEST_MODE", "1")
    store = Store(tmp_path / "pin.db")
    store.register_donor("worker")
    from forgeswarm import v3ops

    pinned = v3ops.set_donor_tier(store, "worker", "tier2", pin_ttl_seconds=0)
    assert pinned["weight"] == 4
    assert pinned["pin_expires_at"] is None
    domain_clock.advance(10**6)
    view = v4ops.evaluate_tiers(store, "worker")
    assert view["next_eval"]["reason"] == "pinned"
    assert store.get_donor("worker")["tier"] == "tier2"
    history = v4ops.tier_history(store, "worker")
    assert history[-1]["source"] == "steward"
    assert history[-1]["reason"] == "steward_set"
    audit = v3ops.get_audit(store)
    assert all(row["kind"] != "tier_auto_changed" for row in audit["entries"])
    released = v4ops.release_pin(store, "worker")
    assert released["released"] is True
    with pytest.raises(Exception, match="PIN_NOT_FOUND"):
        v4ops.release_pin(store, "worker")
    assert COOLDOWN_SECONDS == 3600
    assert ABANDON_PENALTY == 50
    store.close()
