"""Deterministic no-LLM benchmark: 4-agent Hub vs 1-agent restarting Solo.

Both arms face the same locked toy oracle and the same token budget. Costs are
charged with the frozen tokenizer in `token_budget.py`. No model is called.

Solo reloads the full mission bootstrap on every attempt, then pays the
candidate. It walks each slice's decoys before the oracle answer, and it stops
when the next attempt would exceed the budget. A failed attempt is not an
accepted artifact.

Hub assigns one agent to each slice. Each agent pays a short frontier brief
once, then each candidate once. Failed candidates are not retried. The same
budget ceiling applies, and a charge that would exceed it is not taken.
"""

from __future__ import annotations

import json
from pathlib import Path

from token_budget import count_tokens

TOKEN_BUDGET = 36
BOOTSTRAP = "mission build four slices"
BRIEF = "brief slice"

SLICES = ("slice-1", "slice-2", "slice-3", "slice-4")
DECOYS = {
    "slice-1": ("nope1a", "nope1b"),
    "slice-2": ("nope2a", "nope2b"),
    "slice-3": ("nope3a", "nope3b"),
    "slice-4": ("nope4a", "nope4b"),
}
ORACLE = {
    "slice-1": "alpha",
    "slice-2": "beta",
    "slice-3": "gamma",
    "slice-4": "delta",
}


def _charged(charges: list[str]) -> int:
    return sum(count_tokens(item) for item in charges)


def _fits(charges: list[str], more: list[str], budget: int) -> bool:
    return _charged(charges) + _charged(more) <= budget


def _arm(name: str, agents: int, accepted: list[str], charges: list[str]) -> dict:
    tokens = _charged(charges)
    artifacts = len(accepted)
    rate = (artifacts / tokens) if tokens else 0.0
    return {
        "arm": name,
        "agent_count": agents,
        "verified_accepted_artifacts": artifacts,
        "tokens": tokens,
        "artifacts_per_token": rate,
        "accepted": list(accepted),
        "charges": list(charges),
    }


def _run_solo(budget: int) -> dict:
    charges: list[str] = []
    accepted: list[str] = []
    for slice_id in SLICES:
        for candidate in (*DECOYS[slice_id], ORACLE[slice_id]):
            if not _fits(charges, [BOOTSTRAP, candidate], budget):
                return _arm("solo", 1, accepted, charges)
            charges.append(BOOTSTRAP)
            charges.append(candidate)
            if candidate == ORACLE[slice_id]:
                accepted.append(candidate)
                break
    return _arm("solo", 1, accepted, charges)


def _run_hub(budget: int) -> dict:
    charges: list[str] = []
    accepted: list[str] = []
    for slice_id in SLICES:
        if not _fits(charges, [BRIEF], budget):
            break
        charges.append(BRIEF)
        solved = False
        for candidate in (*DECOYS[slice_id], ORACLE[slice_id]):
            if not _fits(charges, [candidate], budget):
                solved = False
                break
            charges.append(candidate)
            if candidate == ORACLE[slice_id]:
                accepted.append(candidate)
                solved = True
                break
        if not solved:
            break
    return _arm("hub", 4, accepted, charges)


def run_benchmark(out_path: Path, token_budget: int = TOKEN_BUDGET) -> dict:
    """Run both arms, reject over-budget ledgers, and write `report.json`."""
    report = {
        "token_budget": token_budget,
        "arms": [_run_hub(token_budget), _run_solo(token_budget)],
    }
    for arm in report["arms"]:
        tokens = _charged(arm["charges"])
        if tokens != arm["tokens"]:
            raise RuntimeError(f"{arm['arm']} token ledger diverged")
        if tokens > token_budget:
            raise RuntimeError(f"{arm['arm']} spent {tokens} over budget {token_budget}")
        if arm["tokens"] == 0:
            if arm["artifacts_per_token"] != 0.0:
                raise RuntimeError(f"{arm['arm']} rate must be 0 when tokens are 0")
        elif arm["artifacts_per_token"] != arm["verified_accepted_artifacts"] / arm["tokens"]:
            raise RuntimeError(f"{arm['arm']} artifacts_per_token diverged")
    out_path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return report
