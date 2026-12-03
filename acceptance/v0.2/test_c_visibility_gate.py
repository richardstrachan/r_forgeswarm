"""v0.2 acceptance C: unverified posts stay hidden, and done requires a check.

Worker posts start unverified. They are omitted from worker `search_context`
and from `get_frontier_brief` until a passing `run_checks` on that task's
current iteration promotes them. A failing check leaves them hidden. Reviewer
and admin agents can still read them.

`complete_task` and `post_review(approve)` are rejected with CHECK_REQUIRED
unless that same iteration has a passing recorded check. `request_changes` is
not gated. This closes the v0.1 `complete_task` bypass.
"""

from __future__ import annotations

import asyncio
from pathlib import Path

from contract import CHECK_REQUIRED, EARLY_STOPPED_STATUS
from support import (
    assert_code,
    call,
    contents_of,
    memory_session,
    read_frontier_brief,
    task_by_id,
    tool_text,
)


def test_worker_posts_stay_hidden_until_a_passing_check(tmp_path: Path):
    asyncio.run(_visibility(tmp_path))


async def _visibility(tmp_path: Path) -> None:
    sentinel = "unverifiedsecret"
    async with memory_session(tmp_path / "gate.db") as session:
        await call(session, "register_agent", agent_id="impl-1", role="implementer")
        await call(session, "register_agent", agent_id="rev-1", role="reviewer")
        await call(session, "register_agent", agent_id="admin-1", role="admin")
        project = await call(session, "create_project", goal="gate", constraints="verify first")
        project_id = project["id"]
        plan = await call(
            session,
            "submit_plan",
            project_id=project_id,
            tasks=[{"title": "gated"}, {"title": "other"}],
        )
        task_id = plan["created_tasks"][0]["id"]
        other_id = plan["created_tasks"][1]["id"]
        await call(session, "claim_task", task_id=task_id, agent_id="impl-1")
        await call(session, "claim_task", task_id=other_id, agent_id="impl-1")
        saved = await call(
            session,
            "save_context",
            project_id=project_id,
            key="hidden-note",
            content=sentinel,
            tags=[],
            agent_id="impl-1",
            task_id=task_id,
        )
        assert saved["id"] >= 1
        other = await call(
            session,
            "save_context",
            project_id=project_id,
            key="other-note",
            content="otherslicepost",
            tags=[],
            agent_id="impl-1",
            task_id=other_id,
        )

        await _assert_hidden(session, project_id, sentinel)
        reviewer = await call(
            session, "search_context", project_id=project_id, query=sentinel, agent_id="rev-1"
        )
        admin = await call(
            session, "search_context", project_id=project_id, query=sentinel, agent_id="admin-1"
        )
        assert sentinel in " ".join(contents_of(reviewer))
        assert sentinel in " ".join(contents_of(admin))

        failed = await call(
            session,
            "run_checks",
            task_id=task_id,
            command='python -c "import sys; sys.exit(1)"',
            cwd=str(tmp_path),
        )
        assert failed["passed"] is False
        await _assert_hidden(session, project_id, sentinel)
        reviewer_again = await call(
            session, "search_context", project_id=project_id, query=sentinel, agent_id="rev-1"
        )
        assert sentinel in " ".join(contents_of(reviewer_again))

        passed = await call(
            session,
            "run_checks",
            task_id=task_id,
            command="python -c \"print('ok')\"",
            cwd=str(tmp_path),
        )
        assert passed["passed"] is True
        visible = await call(
            session, "search_context", project_id=project_id, query=sentinel, agent_id="impl-1"
        )
        assert sentinel in " ".join(contents_of(visible))
        brief = await read_frontier_brief(session, project_id)
        assert sentinel in brief
        assert "otherslicepost" not in brief
        still_hidden = await call(
            session,
            "search_context",
            project_id=project_id,
            query="otherslicepost",
            agent_id="impl-1",
        )
        assert "otherslicepost" not in " ".join(contents_of(still_hidden))
        assert other["id"] != saved["id"]


async def _assert_hidden(session, project_id: int, sentinel: str) -> None:
    worker = await call(
        session, "search_context", project_id=project_id, query=sentinel, agent_id="impl-1"
    )
    anonymous = await call(session, "search_context", project_id=project_id, query=sentinel)
    assert sentinel not in " ".join(contents_of(worker))
    assert sentinel not in " ".join(contents_of(anonymous))
    brief = await read_frontier_brief(session, project_id)
    assert sentinel not in brief


def test_complete_task_requires_a_passing_check_on_this_iteration(tmp_path: Path):
    asyncio.run(_complete_gate(tmp_path))


async def _complete_gate(tmp_path: Path) -> None:
    async with memory_session(tmp_path / "complete.db") as session:
        project = await call(session, "create_project", goal="close bypass", constraints="")
        plan = await call(
            session, "submit_plan", project_id=project["id"], tasks=[{"title": "work"}]
        )
        task_id = plan["created_tasks"][0]["id"]
        await call(session, "claim_task", task_id=task_id, agent_id="impl-1")

        rejected = await session.call_tool(
            "complete_task",
            {"task_id": task_id, "agent_id": "impl-1", "summary": "trust me"},
        )
        assert_code(rejected, CHECK_REQUIRED)
        tasks = await call(session, "list_tasks", project_id=project["id"])
        assert task_by_id(tasks, task_id)["status"] != "done"

        failed = await call(
            session,
            "run_checks",
            task_id=task_id,
            command='python -c "import sys; sys.exit(1)"',
            cwd=str(tmp_path),
        )
        assert failed["passed"] is False
        still = await session.call_tool(
            "complete_task",
            {"task_id": task_id, "agent_id": "impl-1", "summary": "still no"},
        )
        assert_code(still, CHECK_REQUIRED)

        passed = await call(
            session,
            "run_checks",
            task_id=task_id,
            command="python -c \"print('ok')\"",
            cwd=str(tmp_path),
        )
        assert passed["passed"] is True
        done = await call(
            session,
            "complete_task",
            task_id=task_id,
            agent_id="impl-1",
            summary="checked",
        )
        assert done["status"] == "done"
        assert done["summary"] == "checked"


def test_approve_requires_a_passing_check_on_this_iteration(tmp_path: Path):
    asyncio.run(_approve_gate(tmp_path))


async def _approve_gate(tmp_path: Path) -> None:
    async with memory_session(tmp_path / "approve.db") as session:
        project = await call(session, "create_project", goal="review gate", constraints="")
        plan = await call(
            session, "submit_plan", project_id=project["id"], tasks=[{"title": "work"}]
        )
        task_id = plan["created_tasks"][0]["id"]
        await call(session, "claim_task", task_id=task_id, agent_id="impl-1")
        submission = await call(
            session,
            "submit_for_review",
            task_id=task_id,
            agent_id="impl-1",
            content="the diff",
        )
        rejected = await session.call_tool(
            "post_review",
            {
                "submission_id": submission["id"],
                "agent_id": "rev-1",
                "verdict": "approve",
                "comments": "lgtm",
            },
        )
        assert_code(rejected, CHECK_REQUIRED)
        queue = await call(session, "get_review_queue", project_id=project["id"])
        assert any(item["id"] == submission["id"] for item in queue)
        tasks = await call(session, "list_tasks", project_id=project["id"])
        assert task_by_id(tasks, task_id)["status"] != "done"

        await call(
            session,
            "run_checks",
            task_id=task_id,
            command="python -c \"print('ok')\"",
            cwd=str(tmp_path),
        )
        approved = await call(
            session,
            "post_review",
            submission_id=submission["id"],
            agent_id="rev-1",
            verdict="approve",
            comments="checks passed",
        )
        assert approved["verdict"] == "approve"
        tasks = await call(session, "list_tasks", project_id=project["id"])
        assert task_by_id(tasks, task_id)["status"] == "done"


def test_new_iteration_needs_a_new_passing_check(tmp_path: Path):
    asyncio.run(_iteration_gate(tmp_path))


async def _iteration_gate(tmp_path: Path) -> None:
    async with memory_session(tmp_path / "iter.db") as session:
        project = await call(session, "create_project", goal="iterations", constraints="")
        plan = await call(
            session, "submit_plan", project_id=project["id"], tasks=[{"title": "work"}]
        )
        task_id = plan["created_tasks"][0]["id"]
        await call(session, "claim_task", task_id=task_id, agent_id="impl-1")
        await call(
            session,
            "run_checks",
            task_id=task_id,
            command="python -c \"print('ok')\"",
            cwd=str(tmp_path),
        )
        first = await call(
            session,
            "submit_for_review",
            task_id=task_id,
            agent_id="impl-1",
            content="v1",
        )
        bounced = await call(
            session,
            "post_review",
            submission_id=first["id"],
            agent_id="rev-1",
            verdict="request_changes",
            comments="again",
        )
        assert bounced["verdict"] == "request_changes"
        tasks = await call(session, "list_tasks", project_id=project["id"])
        current = task_by_id(tasks, task_id)
        assert current["iteration"] == 1
        assert current["status"] != EARLY_STOPPED_STATUS

        bypass = await session.call_tool(
            "complete_task",
            {"task_id": task_id, "agent_id": "impl-1", "summary": "old check"},
        )
        assert_code(bypass, CHECK_REQUIRED)
        assert CHECK_REQUIRED in (tool_text(bypass) + str(bypass.structuredContent))

        second = await call(
            session,
            "submit_for_review",
            task_id=task_id,
            agent_id="impl-1",
            content="v2",
        )
        stale = await session.call_tool(
            "post_review",
            {"submission_id": second["id"], "agent_id": "rev-1", "verdict": "approve"},
        )
        assert_code(stale, CHECK_REQUIRED)

        await call(
            session,
            "run_checks",
            task_id=task_id,
            command="python -c \"print('ok-again')\"",
            cwd=str(tmp_path),
        )
        approved = await call(
            session,
            "post_review",
            submission_id=second["id"],
            agent_id="rev-1",
            verdict="approve",
        )
        assert approved["verdict"] == "approve"
        tasks = await call(session, "list_tasks", project_id=project["id"])
        assert task_by_id(tasks, task_id)["status"] == "done"
