"""v0.2 acceptance B: bounded, cache-stable frontier brief.

The brief is worker-facing. It keeps decisions and the recent verified
failed-approach posts ahead of untagged context, drops what does not fit in
80 lines and 2000 frozen tokens, and omits raw discussion transcripts and
unverified posts. The first PREFIX_LINES lines stay byte-identical when a new
failed-approach is verified.
"""

from __future__ import annotations

import ast
import asyncio
import inspect
from pathlib import Path

import pytest

import token_budget
from contract import (
    FAILED_APPROACH_TAG,
    MAX_BRIEF_LINES,
    MAX_BRIEF_TOKENS,
    PREFIX_LINES,
    RECENT_FAILED_APPROACHES,
    brief_prefix,
)
from support import (
    call,
    context_section,
    decisions_section,
    failed_section,
    memory_session,
    read_frontier_brief,
)
from token_budget import FROZEN_CONTEXT_DIGEST, count_tokens, payload_key, tokenize


def test_frozen_tokenizer_splits_whitespace_and_punctuation():
    assert tokenize("hello world") == ["hello", "world"]
    assert tokenize("foo, bar!") == ["foo", ",", "bar", "!"]
    assert tokenize("a-b") == ["a", "-", "b"]
    assert tokenize("it's") == ["it", "'", "s"]
    assert tokenize("  spaced\t\nlines ") == ["spaced", "lines"]
    assert tokenize("") == []
    assert tokenize("café menu") == ["café", "menu"]
    assert count_tokens("one two three") == 3
    with pytest.raises(TypeError):
        tokenize(None)  # type: ignore[arg-type]
    assert payload_key("context", "same text") == FROZEN_CONTEXT_DIGEST
    assert payload_key("context", "same text") != payload_key("decision", "same text")
    assert set(inspect.signature(count_tokens).parameters) == {"text"}
    source = Path(token_budget.__file__).read_text(encoding="utf-8")
    imported: list[str] = []
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Import):
            imported.extend(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.append(node.module.split(".")[0])
    assert "tiktoken" not in imported
    assert "transformers" not in imported


def _huge(sentinel: str, tokens: int = 3000) -> str:
    return sentinel + " " + " ".join(["pad"] * (tokens - 1))


def _assert_budget(brief: str) -> None:
    assert len(brief.splitlines()) <= MAX_BRIEF_LINES
    assert count_tokens(brief) <= MAX_BRIEF_TOKENS


def test_frontier_brief_is_bounded_stable_and_ordered(tmp_path: Path):
    asyncio.run(_frontier_brief(tmp_path))


async def _frontier_brief(tmp_path: Path) -> None:
    goal = "ship the parser"
    constraints = "stdlib only"
    old_one = _huge("oldhugeone")
    old_two = _huge("oldhugetwo")
    filler = _huge("hugefiller")
    assert count_tokens(old_one) > MAX_BRIEF_TOKENS
    assert count_tokens(filler) > MAX_BRIEF_TOKENS
    recent = [f"recentfail{index}" for index in range(1, RECENT_FAILED_APPROACHES + 1)]

    async with memory_session(tmp_path / "brief.db") as session:
        project = await call(session, "create_project", goal=goal, constraints=constraints)
        project_id = project["id"]
        plan = await call(
            session,
            "submit_plan",
            project_id=project_id,
            tasks=[{"title": "main slice"}, {"title": "side slice"}],
        )
        main_id = plan["created_tasks"][0]["id"]
        side_id = plan["created_tasks"][1]["id"]
        await call(session, "claim_task", task_id=main_id, agent_id="impl-1")
        await call(session, "claim_task", task_id=side_id, agent_id="impl-1")
        await call(
            session,
            "record_decision",
            project_id=project_id,
            decision="decisionone",
            rationale="because one",
            agent_id="planner",
        )
        await call(
            session,
            "record_decision",
            project_id=project_id,
            decision="decisiontwo",
            rationale="because two",
            agent_id="planner",
        )
        disc = await call(
            session,
            "open_discussion",
            project_id=project_id,
            topic="how should the parser fail",
            agent_id="impl-1",
        )
        await call(
            session,
            "post_to_discussion",
            discussion_id=disc["id"],
            agent_id="impl-1",
            position="transcriptsecret keep this out of the brief",
        )
        await call(
            session,
            "save_context",
            project_id=project_id,
            key="unverified-side",
            content="unverifiedsecret",
            tags=[],
            agent_id="impl-1",
            task_id=side_id,
        )
        for index, body in enumerate((old_one, old_two), start=1):
            await call(
                session,
                "save_context",
                project_id=project_id,
                key=f"old-fail-{index}",
                content=body,
                tags=[FAILED_APPROACH_TAG],
                agent_id="impl-1",
                task_id=main_id,
            )
        for name in recent:
            await call(
                session,
                "save_context",
                project_id=project_id,
                key=name,
                content=name,
                tags=[FAILED_APPROACH_TAG],
                agent_id="impl-1",
                task_id=main_id,
            )
        await call(
            session,
            "save_context",
            project_id=project_id,
            key="keep-untagged",
            content="keepuntagged",
            tags=[],
            agent_id="impl-1",
            task_id=main_id,
        )
        await call(
            session,
            "save_context",
            project_id=project_id,
            key="huge-filler",
            content=filler,
            tags=[],
            agent_id="impl-1",
            task_id=main_id,
        )
        passed = await call(
            session,
            "run_checks",
            task_id=main_id,
            command="python -c \"print('ok')\"",
            cwd=str(tmp_path),
        )
        assert passed["passed"] is True

        first = await read_frontier_brief(session, project_id)
        second = await read_frontier_brief(session, project_id)
        assert first == second
        _assert_shape(first, project_id, goal, constraints, recent)

        await call(
            session,
            "save_context",
            project_id=project_id,
            key="fa-new",
            content="fanew",
            tags=[FAILED_APPROACH_TAG],
            agent_id="impl-1",
            task_id=main_id,
        )
        await call(
            session,
            "run_checks",
            task_id=main_id,
            command="python -c \"print('ok')\"",
            cwd=str(tmp_path),
        )
        third = await read_frontier_brief(session, project_id)

    assert third.splitlines()[:PREFIX_LINES] == first.splitlines()[:PREFIX_LINES]
    assert third.splitlines()[:PREFIX_LINES] == brief_prefix(project_id, goal, constraints)
    assert third != first
    assert "fanew" in failed_section(third)
    _assert_budget(third)


def _assert_shape(brief: str, project_id: int, goal: str, constraints: str, recent: list[str]) -> None:
    _assert_budget(brief)
    lines = brief.splitlines()
    assert lines[:PREFIX_LINES] == brief_prefix(project_id, goal, constraints)
    decisions = decisions_section(brief)
    failed = failed_section(brief)
    context = context_section(brief)
    assert "decisionone" in decisions and "decisiontwo" in decisions
    assert decisions.index("decisionone") < decisions.index("decisiontwo")
    for name in recent:
        assert name in failed, name
    positions = [failed.index(name) for name in recent]
    assert positions == sorted(positions)
    assert "keepuntagged" in context
    whole_failed_before_context = brief.index("## failed-approaches") < brief.index("## context")
    assert whole_failed_before_context
    assert "keepuntagged" not in failed
    for name in recent:
        assert name not in context
    for hidden in ("oldhugeone", "oldhugetwo", "hugefiller", "unverifiedsecret", "transcriptsecret"):
        assert hidden not in brief
