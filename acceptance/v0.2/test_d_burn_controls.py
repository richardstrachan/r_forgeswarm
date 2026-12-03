"""v0.2 acceptance D: budgets, payload dedup, and early stop.

Caps are optional arguments on `create_project` (`mission_token_cap`,
`mission_call_cap`) and `register_agent` (`token_cap`, `call_cap`). Omitted
caps are unlimited. Metered writes are `save_context` (text = content) and
`record_decision` (text = decision). Token charges use
`token_budget.count_tokens` on that primary text only. Planning,
registration, reads, checks, and steering are not metered. A rejected call
inserts no row and does not consume budget.

Dedup key is `payload_key(type, content)` from `token_budget.py`. A repeat
returns the existing id or DUPLICATE and does not spend a call or tokens.

K=3 consecutive failed checks, or 3 failed-approach posts, move that slice to
`early_stopped`. Further worker claims and posts on it return EARLY_STOP.
Other slices stay claimable. A passing check resets the check streak.
"""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

from contract import (
    BUDGET_EXCEEDED,
    CONTEXT_TYPE,
    DECISION_TYPE,
    EARLY_STOP,
    EARLY_STOP_K,
    EARLY_STOPPED_STATUS,
    FAILED_APPROACH_TAG,
)
from support import assert_code, assert_duplicate, call, contents_of, memory_session, task_by_id
from token_budget import count_tokens, payload_key


def test_mission_and_agent_call_caps_do_not_insert(tmp_path: Path):
    asyncio.run(_call_caps(tmp_path))


async def _call_caps(tmp_path: Path) -> None:
    async with memory_session(tmp_path / "calls.db") as session:
        await call(session, "register_agent", agent_id="rev-1", role="reviewer")
        project = await call(
            session,
            "create_project",
            goal="calls",
            constraints="",
            mission_token_cap=10_000,
            mission_call_cap=2,
        )
        project_id = project["id"]
        await call(
            session,
            "register_agent",
            agent_id="impl-1",
            role="implementer",
            token_cap=10_000,
            call_cap=1,
        )
        await call(
            session,
            "register_agent",
            agent_id="impl-2",
            role="implementer",
            token_cap=10_000,
            call_cap=5,
        )
        first = await call(
            session,
            "save_context",
            project_id=project_id,
            key="a",
            content="alpha",
            agent_id="impl-1",
        )
        assert first["content"] == "alpha"
        over_agent = await session.call_tool(
            "save_context",
            {"project_id": project_id, "key": "b", "content": "beta", "agent_id": "impl-1"},
        )
        assert_code(over_agent, BUDGET_EXCEEDED)
        other = await call(
            session,
            "save_context",
            project_id=project_id,
            key="c",
            content="gamma",
            agent_id="impl-2",
        )
        assert other["content"] == "gamma"
        over_mission = await session.call_tool(
            "save_context",
            {"project_id": project_id, "key": "d", "content": "delta", "agent_id": "impl-2"},
        )
        assert_code(over_mission, BUDGET_EXCEEDED)
        visible = await call(
            session, "search_context", project_id=project_id, query="", agent_id="rev-1"
        )
        blob = " ".join(contents_of(visible))
        assert "alpha" in blob and "gamma" in blob
        assert "beta" not in blob and "delta" not in blob


def test_mission_and_agent_token_caps_do_not_insert(tmp_path: Path):
    asyncio.run(_token_caps(tmp_path))


async def _token_caps(tmp_path: Path) -> None:
    small = "alpha"
    bigger = "beta gamma"
    assert count_tokens(small) == 1
    assert count_tokens(bigger) == 2
    async with memory_session(tmp_path / "tokens.db") as session:
        await call(session, "register_agent", agent_id="rev-1", role="reviewer")
        project = await call(
            session,
            "create_project",
            goal="tokens",
            constraints="",
            mission_token_cap=3,
            mission_call_cap=10,
        )
        project_id = project["id"]
        await call(
            session,
            "register_agent",
            agent_id="impl-1",
            role="implementer",
            token_cap=1,
            call_cap=10,
        )
        await call(
            session,
            "register_agent",
            agent_id="impl-2",
            role="implementer",
            token_cap=3,
            call_cap=10,
        )
        saved = await call(
            session,
            "save_context",
            project_id=project_id,
            key="small",
            content=small,
            agent_id="impl-1",
        )
        assert saved["content"] == small
        over_agent = await session.call_tool(
            "save_context",
            {
                "project_id": project_id,
                "key": "bigger",
                "content": bigger,
                "agent_id": "impl-1",
            },
        )
        assert_code(over_agent, BUDGET_EXCEEDED)
        fitted = await call(
            session,
            "save_context",
            project_id=project_id,
            key="fits-mission",
            content=bigger,
            agent_id="impl-2",
        )
        assert fitted["content"] == bigger
        over_mission = await session.call_tool(
            "save_context",
            {"project_id": project_id, "key": "overflow", "content": "delta", "agent_id": "impl-2"},
        )
        assert_code(over_mission, BUDGET_EXCEEDED)
        visible = await call(
            session, "search_context", project_id=project_id, query="", agent_id="rev-1"
        )
        blob = " ".join(contents_of(visible))
        assert small in blob and bigger in blob
        assert "delta" not in blob.split()


def test_payload_dedup_does_not_burn_budget(tmp_path: Path):
    asyncio.run(_dedup(tmp_path))


async def _dedup(tmp_path: Path) -> None:
    async with memory_session(tmp_path / "dedup.db") as session:
        await call(session, "register_agent", agent_id="rev-1", role="reviewer")
        project = await call(
            session,
            "create_project",
            goal="dedup",
            constraints="",
            mission_token_cap=10_000,
            mission_call_cap=4,
        )
        project_id = project["id"]
        await call(
            session,
            "register_agent",
            agent_id="impl-1",
            role="implementer",
            token_cap=10_000,
            call_cap=10,
        )
        assert payload_key(CONTEXT_TYPE, "alpha") != payload_key(DECISION_TYPE, "alpha")
        first = await call(
            session,
            "save_context",
            project_id=project_id,
            key="k1",
            content="alpha",
            agent_id="impl-1",
        )
        again = await session.call_tool(
            "save_context",
            {"project_id": project_id, "key": "k2", "content": "alpha", "agent_id": "impl-1"},
        )
        assert_duplicate(again, first["id"])
        second = await call(
            session,
            "save_context",
            project_id=project_id,
            key="k3",
            content="beta",
            agent_id="impl-1",
        )
        assert second["id"] != first["id"]
        decision = await call(
            session,
            "record_decision",
            project_id=project_id,
            decision="Use WAL",
            agent_id="impl-1",
        )
        repeated = await session.call_tool(
            "record_decision",
            {"project_id": project_id, "decision": "Use WAL", "agent_id": "impl-1"},
        )
        assert_duplicate(repeated, decision["id"])
        # Four billable writes fit. The two duplicates must not have consumed
        # either of the remaining calls, so one more new decision still fits
        # and the one after that is the first rejection.
        follow = await call(
            session,
            "record_decision",
            project_id=project_id,
            decision="Use Postgres",
            agent_id="impl-1",
        )
        assert follow["id"] != decision["id"]
        overflow = await session.call_tool(
            "record_decision",
            {"project_id": project_id, "decision": "Use MySQL", "agent_id": "impl-1"},
        )
        assert_code(overflow, BUDGET_EXCEEDED)
        hits = await call(
            session, "search_context", project_id=project_id, query="alpha", agent_id="rev-1"
        )
        alpha_ids = [hit["id"] for hit in hits if hit.get("content") == "alpha"]
        assert alpha_ids == [first["id"]]
        resource = await session.read_resource(f"swarm://project/{project_id}/decisions")
        rows = json.loads(resource.contents[0].text)
        texts = [row["decision"] for row in rows]
        assert texts.count("Use WAL") == 1
        assert "Use Postgres" in texts
        assert "Use MySQL" not in texts


def test_three_failed_checks_early_stop_one_slice(tmp_path: Path):
    asyncio.run(_check_streak(tmp_path))


async def _run(session, task_id: int, cwd: Path, ok: bool):
    command = "python -c \"print('ok')\"" if ok else 'python -c "import sys; sys.exit(1)"'
    return await call(session, "run_checks", task_id=task_id, command=command, cwd=str(cwd))


async def _check_streak(tmp_path: Path) -> None:
    async with memory_session(tmp_path / "streak.db") as session:
        project = await call(session, "create_project", goal="streak", constraints="")
        project_id = project["id"]
        plan = await call(
            session,
            "submit_plan",
            project_id=project_id,
            tasks=[{"title": "fragile"}, {"title": "healthy"}],
        )
        fragile = plan["created_tasks"][0]["id"]
        healthy = plan["created_tasks"][1]["id"]
        await call(session, "claim_task", task_id=fragile, agent_id="impl-1")

        for _ in range(EARLY_STOP_K - 1):
            failed = await _run(session, fragile, tmp_path, ok=False)
            assert failed["passed"] is False
        passed = await _run(session, fragile, tmp_path, ok=True)
        assert passed["passed"] is True
        for _ in range(EARLY_STOP_K - 1):
            await _run(session, fragile, tmp_path, ok=False)
        tasks = await call(session, "list_tasks", project_id=project_id)
        assert task_by_id(tasks, fragile)["status"] != EARLY_STOPPED_STATUS

        await _run(session, fragile, tmp_path, ok=False)
        tasks = await call(session, "list_tasks", project_id=project_id)
        assert task_by_id(tasks, fragile)["status"] == EARLY_STOPPED_STATUS
        ready = await call(session, "list_tasks", project_id=project_id, ready_only=True)
        assert fragile not in [row["id"] for row in ready]
        assert healthy in [row["id"] for row in ready]

        claim = await session.call_tool(
            "claim_task", {"task_id": fragile, "agent_id": "impl-2"}
        )
        assert_code(claim, EARLY_STOP)
        post = await session.call_tool(
            "save_context",
            {
                "project_id": project_id,
                "key": "after-stop",
                "content": "nope",
                "agent_id": "impl-1",
                "task_id": fragile,
            },
        )
        assert_code(post, EARLY_STOP)
        taken = await call(session, "claim_task", task_id=healthy, agent_id="impl-2")
        assert taken["claimed_by"] == "impl-2"


def test_three_failed_approach_posts_early_stop_one_slice(tmp_path: Path):
    asyncio.run(_approach_streak(tmp_path))


async def _approach_streak(tmp_path: Path) -> None:
    async with memory_session(tmp_path / "approaches.db") as session:
        project = await call(session, "create_project", goal="approaches", constraints="")
        project_id = project["id"]
        plan = await call(
            session,
            "submit_plan",
            project_id=project_id,
            tasks=[{"title": "fragile"}, {"title": "healthy"}],
        )
        fragile = plan["created_tasks"][0]["id"]
        healthy = plan["created_tasks"][1]["id"]
        await call(session, "claim_task", task_id=fragile, agent_id="impl-1")
        for index in range(EARLY_STOP_K - 1):
            await call(
                session,
                "save_context",
                project_id=project_id,
                key=f"fail-{index}",
                content=f"approach{index}",
                tags=[FAILED_APPROACH_TAG],
                agent_id="impl-1",
                task_id=fragile,
            )
        tasks = await call(session, "list_tasks", project_id=project_id)
        assert task_by_id(tasks, fragile)["status"] != EARLY_STOPPED_STATUS
        await call(
            session,
            "save_context",
            project_id=project_id,
            key="fail-last",
            content="approachlast",
            tags=[FAILED_APPROACH_TAG],
            agent_id="impl-1",
            task_id=fragile,
        )
        tasks = await call(session, "list_tasks", project_id=project_id)
        assert task_by_id(tasks, fragile)["status"] == EARLY_STOPPED_STATUS
        extra = await session.call_tool(
            "save_context",
            {
                "project_id": project_id,
                "key": "fail-extra",
                "content": "approachextra",
                "tags": [FAILED_APPROACH_TAG],
                "agent_id": "impl-1",
                "task_id": fragile,
            },
        )
        assert_code(extra, EARLY_STOP)
        claim = await session.call_tool("claim_task", {"task_id": fragile, "agent_id": "impl-2"})
        assert_code(claim, EARLY_STOP)
        taken = await call(session, "claim_task", task_id=healthy, agent_id="impl-2")
        assert taken["status"] == "claimed"
