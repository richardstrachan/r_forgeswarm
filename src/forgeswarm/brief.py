"""Cache-prefix-stable frontier brief.

The first six lines depend only on the project id, goal, constraints, and the
current steering line. Decisions and the recent verified failed approaches are
kept ahead of context. Entries that do not fit in the line or token budget are
dropped whole; nothing is truncated mid-entry.
"""

from __future__ import annotations

from .limits import (
    BRIEF_HEADER,
    MAX_BRIEF_LINES,
    MAX_BRIEF_TOKENS,
    SECTION_CONTEXT,
    SECTION_DECISIONS,
    SECTION_FAILED,
)
from .tokens import count_tokens


def one_line(text: str) -> str:
    """Collapse CR/LF so a stored value stays a single physical line."""
    if "\n" not in text and "\r" not in text:
        return text
    return " ".join(text.replace("\r", " ").replace("\n", " ").split())


def steering_value(steering: str) -> str:
    if not steering or not steering.strip():
        return "-"
    return one_line(steering) or "-"


def _assemble(
    prefix: list[str],
    decisions: list[str],
    failed: list[str],
    context: list[str],
) -> list[str]:
    return [
        *prefix,
        SECTION_DECISIONS,
        *decisions,
        SECTION_FAILED,
        *failed,
        SECTION_CONTEXT,
        *context,
    ]


def _within_budget(lines: list[str]) -> bool:
    if len(lines) > MAX_BRIEF_LINES:
        return False
    return count_tokens("\n".join(lines) + "\n") <= MAX_BRIEF_TOKENS


def _take(prefix: list[str], chosen: list[list[str]], incoming: list[str], slot: int) -> None:
    for line in incoming:
        trial = [list(group) for group in chosen]
        trial[slot] = trial[slot] + [line]
        if _within_budget(_assemble(prefix, *trial)):
            chosen[slot].append(line)


def render_frontier_brief(
    *,
    project_id: int,
    goal: str,
    constraints: str,
    steering: str,
    decisions: list[str],
    failed: list[str],
    high_signal: list[str],
    context: list[str],
) -> str:
    """Render the worker brief. Section order is fixed; content is best-effort."""
    prefix = [
        BRIEF_HEADER,
        f"project_id: {project_id}",
        f"goal: {one_line(goal)}",
        f"constraints: {one_line(constraints)}",
        f"steering: {steering_value(steering)}",
        "---",
    ]
    chosen: list[list[str]] = [[], [], []]
    _take(prefix, chosen, decisions, 0)
    _take(prefix, chosen, failed, 1)
    _take(prefix, chosen, high_signal + context, 2)
    lines = _assemble(prefix, *chosen)
    return "\n".join(lines) + "\n"
