"""v0.3 acceptance E: live multi-agent HTTP benchmark.

``bench_harness.py`` is the locked driver. Two agents share one server and
finish the gated loop without opening the database themselves.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

import bench_harness
from bench_harness import run_live_bench
from contract import BENCH_REPORT_KEYS, LEDGER_UNITS


def test_live_bench_two_agents(tmp_path: Path):
    destination = tmp_path / "report.json"
    report = run_live_bench(tmp_path / "bench.db", agents=2, out_path=destination)
    loaded = json.loads(destination.read_text(encoding="utf-8"))
    assert loaded == report
    assert tuple(sorted(report)) == tuple(sorted(BENCH_REPORT_KEYS))
    assert report["agents"] == 2
    assert report["claimed"] == 2
    assert report["artifacts"] == 2
    assert report["checks_passed"] == 2
    assert report["reviews_approved"] == 2
    assert report["self_reviews_rejected"] == 2
    assert report["promoted_refs"] == 2
    assert report["ledger_ok"] is True
    assert report["ledger_entries"] == 6
    assert report["total_units"] == 2 * (
        LEDGER_UNITS["task"] + LEDGER_UNITS["artifact"] + LEDGER_UNITS["review"]
    )
    assert report["gate_bypasses"] == 0
    assert report["elapsed_seconds"] >= 0


def test_live_bench_rejects_fewer_than_two_agents(tmp_path: Path):
    with pytest.raises(ValueError, match=r"N >= 2"):
        run_live_bench(tmp_path / "bench.db", agents=1)


def test_bench_harness_is_http_only():
    text = Path(bench_harness.__file__).read_text(encoding="utf-8")
    assert "forgeswarm.store" not in text
    assert "import sqlite3" not in text
    assert "sqlite3.connect" not in text
