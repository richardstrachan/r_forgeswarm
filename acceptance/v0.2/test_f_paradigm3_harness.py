"""v0.2 acceptance F: deterministic hub-vs-solo benchmark.

`harness.py` writes `report.json` for a 4-agent Hub arm and a 1-agent
restarting Solo arm on one locked toy oracle and one token budget. The test
recomputes the ledger with the frozen tokenizer and checks Hub against Solo.
"""

from __future__ import annotations

import json
from pathlib import Path

from harness import (
    BOOTSTRAP,
    BRIEF,
    ORACLE,
    TOKEN_BUDGET,
    run_benchmark,
)
from token_budget import count_tokens


def _check_arm(arm: dict, budget: int, oracle_values: set[str]) -> None:
    assert arm["tokens"] == sum(count_tokens(charge) for charge in arm["charges"])
    assert arm["tokens"] <= budget
    assert arm["verified_accepted_artifacts"] == len(arm["accepted"])
    assert len(arm["accepted"]) == len(set(arm["accepted"]))
    assert set(arm["accepted"]) <= oracle_values
    for artifact in arm["accepted"]:
        assert artifact in arm["charges"]
    if arm["tokens"] == 0:
        assert arm["artifacts_per_token"] == 0.0
    else:
        assert arm["artifacts_per_token"] == arm["verified_accepted_artifacts"] / arm["tokens"]


def test_hub_beats_restarting_solo_on_the_locked_fixture(tmp_path: Path):
    destination = tmp_path / "report.json"
    report = run_benchmark(destination)
    again = run_benchmark(tmp_path / "report-again.json")
    assert destination.read_bytes() == (tmp_path / "report-again.json").read_bytes()
    assert report == again
    loaded = json.loads(destination.read_text(encoding="utf-8"))
    assert loaded == report

    assert report["token_budget"] == TOKEN_BUDGET == 36
    by_arm = {arm["arm"]: arm for arm in report["arms"]}
    assert set(by_arm) == {"hub", "solo"}
    hub, solo = by_arm["hub"], by_arm["solo"]
    oracle_values = set(ORACLE.values())
    _check_arm(hub, TOKEN_BUDGET, oracle_values)
    _check_arm(solo, TOKEN_BUDGET, oracle_values)

    assert hub["agent_count"] == 4
    assert solo["agent_count"] == 1
    assert hub["charges"].count(BRIEF) == 4
    assert BOOTSTRAP not in hub["charges"]
    assert solo["charges"].count(BOOTSTRAP) > solo["verified_accepted_artifacts"]
    assert hub["verified_accepted_artifacts"] >= solo["verified_accepted_artifacts"]
    assert hub["artifacts_per_token"] >= solo["artifacts_per_token"]
    assert hub["verified_accepted_artifacts"] > solo["verified_accepted_artifacts"]
    for required in ("arm", "verified_accepted_artifacts", "tokens", "artifacts_per_token"):
        assert required in hub and required in solo


def test_budget_accounting_holds_when_the_ceiling_is_tight(tmp_path: Path):
    report = run_benchmark(tmp_path / "report.json", token_budget=3)
    assert report["token_budget"] == 3
    oracle_values = set(ORACLE.values())
    for arm in report["arms"]:
        _check_arm(arm, 3, oracle_values)
    by_arm = {arm["arm"]: arm for arm in report["arms"]}
    assert by_arm["hub"]["verified_accepted_artifacts"] >= by_arm["solo"]["verified_accepted_artifacts"]
    assert by_arm["hub"]["artifacts_per_token"] >= by_arm["solo"]["artifacts_per_token"]
