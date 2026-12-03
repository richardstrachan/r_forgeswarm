"""Frozen constants for the v0.2 Mission #1 contract.

The acceptance tests are the spec. A future server satisfies them by matching
these values; it should not import this module at runtime.
"""

from __future__ import annotations

PREFIX_LINES = 6
MAX_BRIEF_LINES = 80
MAX_BRIEF_TOKENS = 2000
RECENT_FAILED_APPROACHES = 5
EARLY_STOP_K = 3

BRIEF_HEADER = "FORGESWARM FRONTIER BRIEF v0.2"
SECTION_DECISIONS = "## decisions"
SECTION_FAILED = "## failed-approaches"
SECTION_CONTEXT = "## context"

CHECK_REQUIRED = "CHECK_REQUIRED"
BUDGET_EXCEEDED = "BUDGET_EXCEEDED"
DUPLICATE = "DUPLICATE"
EARLY_STOP = "EARLY_STOP"
PAUSED = "PAUSED"
EARLY_STOPPED_STATUS = "early_stopped"
FAILED_APPROACH_TAG = "failed-approach"

CONTEXT_TYPE = "context"
DECISION_TYPE = "decision"


def brief_prefix(
    project_id: int, goal: str, constraints: str, steering: str = "-"
) -> list[str]:
    """Cache-stable head of `get_frontier_brief`.

    The first PREFIX_LINES lines are exactly this list. Appending a
    failed-approach post (and re-verifying it) must not change them. `goal`,
    `constraints`, and `steering` are single physical lines.
    """
    lines = [
        BRIEF_HEADER,
        f"project_id: {project_id}",
        f"goal: {goal}",
        f"constraints: {constraints}",
        f"steering: {steering}",
        "---",
    ]
    if len(lines) != PREFIX_LINES:
        raise RuntimeError("PREFIX_LINES drifted from brief_prefix()")
    return lines
