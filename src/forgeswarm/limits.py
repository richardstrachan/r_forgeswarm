"""v0.2 numeric limits and worker-facing error codes.

Kept local so the server does not import the frozen acceptance package.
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
NOISE_TAG = "noise"
HIGH_SIGNAL_TAG = "high-signal"
CONTEXT_TYPE = "context"
DECISION_TYPE = "decision"

INSPECTOR_ROLES = frozenset({"reviewer", "admin"})


def coded(code: str, detail: str) -> str:
    """Error text that always contains the stable machine code."""
    return f"{code}: {detail}"
