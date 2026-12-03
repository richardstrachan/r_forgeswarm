"""Regression tests for the v0.2 adversarial-audit blockers.

These sit beside the v0.1 suite. They do not change the locked acceptance oracle.
"""

from __future__ import annotations

import os
import stat
import subprocess
import sys
from pathlib import Path

import pytest

from forgeswarm.server import create_server
from forgeswarm.steering import bearer_matches, configure_token, resolve_token
from forgeswarm.store import Store, StoreError
from forgeswarm.tools.checks import scrubbed_child_env

_CAP_WORKER = """
import sys
from forgeswarm.store import Store, StoreError

db, project_id, agent, content = sys.argv[1:]
store = Store(db)
try:
    row = store.save_context(int(project_id), content, content, author=agent)
    print("OK", row.id)
except StoreError as exc:
    print("ERR", exc)
finally:
    store.close()
"""


@pytest.fixture()
def store(tmp_path):
    saved = Store(tmp_path / "audit.db")
    yield saved
    saved.close()


def _project_with_task(store: Store, *, call_cap=None):
    project = store.create_project("audit", mission_call_cap=call_cap)
    task = store.create_task(project.id, "slice")
    return project, task


def _failures(store: Store, task_id: int) -> int:
    row = store._conn.execute(
        "SELECT approach_failures, status FROM tasks WHERE id=?", (task_id,)
    ).fetchone()
    return row["approach_failures"], row["status"]


def test_approve_does_not_clear_early_stopped(store):
    project, task = _project_with_task(store)
    store.claim_task(task.id, "impl-1")
    store.record_check(task.id, "python -c pass", 0, "ok", "", 0.01)
    submission = store.submit_for_review(task.id, "impl-1", content="the diff")
    store._conn.execute(
        "UPDATE tasks SET status='early_stopped', claimed_by=NULL, lease_expires_at=NULL WHERE id=?",
        (task.id,),
    )
    with pytest.raises(StoreError, match="EARLY_STOP"):
        store.post_review(submission.id, reviewer="rev-1", verdict="approve", require_check=True)
    current = store.get_task(task.id)
    assert current.status == "early_stopped"
    assert store.get_submission(submission.id).status == "pending"
    assert project.id == current.project_id


def test_complete_freezes_failed_approach_streak_without_listing(store):
    project, task = _project_with_task(store)
    store.claim_task(task.id, "impl-1")
    for index in range(7):
        store.save_context(
            project.id,
            key=f"fail-{index}",
            content=f"approach-{index}",
            tags=["failed-approach"],
            author="impl-1",
            task_id=task.id,
        )
    # The brief may record more than K failures before anyone lists the board.
    count, status = _failures(store, task.id)
    assert count == 7
    assert status == "claimed"
    store.record_check(task.id, "python -c pass", 0, "ok", "", 0.01)
    with pytest.raises(StoreError, match="EARLY_STOP"):
        store.complete_task(task.id, "impl-1", summary="ship it", require_check=True)
    current = store.get_task(task.id)
    assert current.status == "early_stopped"
    assert current.summary != "ship it"


def test_listing_then_another_post_is_early_stop(store):
    project, task = _project_with_task(store)
    store.claim_task(task.id, "impl-1")
    for index in range(3):
        store.save_context(
            project.id,
            key=f"fail-{index}",
            content=f"approach-{index}",
            tags=["failed-approach"],
            author="impl-1",
            task_id=task.id,
        )
    listed = store.list_tasks(project.id)
    assert listed[0].status == "early_stopped"
    with pytest.raises(StoreError, match="EARLY_STOP"):
        store.save_context(
            project.id,
            key="fail-extra",
            content="approach-extra",
            tags=["failed-approach"],
            author="impl-1",
            task_id=task.id,
        )


def test_failed_approach_update_counts_but_dedup_does_not(store):
    project, task = _project_with_task(store)
    store.claim_task(task.id, "impl-1")
    store.save_context(
        project.id, "k", "one", tags=["failed-approach"], author="impl-1", task_id=task.id
    )
    store.save_context(
        project.id, "k", "two", tags=["failed-approach"], author="impl-1", task_id=task.id
    )
    again = store.save_context(
        project.id, "other", "two", tags=["failed-approach"], author="impl-1", task_id=task.id
    )
    count, _status = _failures(store, task.id)
    assert count == 2
    assert again.content == "two"


def test_multiprocess_cap_and_dedup(tmp_path):
    db = tmp_path / "race.db"
    store = Store(db)
    project = store.create_project("caps", mission_call_cap=1)
    store.register_agent("impl-1", call_cap=5)
    store.close()

    def spawn(content: str) -> subprocess.Popen[str]:
        return subprocess.Popen(
            [sys.executable, "-c", _CAP_WORKER, str(db), str(project.id), "impl-1", content],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )

    first = spawn("alpha-body")
    second = spawn("beta-body")
    out_a, err_a = first.communicate(timeout=20)
    out_b, err_b = second.communicate(timeout=20)
    assert first.returncode == 0, err_a
    assert second.returncode == 0, err_b
    lines = [out_a.strip(), out_b.strip()]
    assert sum(line.startswith("OK") for line in lines) == 1, lines
    assert any("BUDGET_EXCEEDED" in line for line in lines), lines

    check = Store(db)
    hits = check.search_context(project.id, "")
    assert len(hits) == 1
    check.close()

    dup_db = tmp_path / "dedup.db"
    dup = Store(dup_db)
    dup_project = dup.create_project("dedup", mission_call_cap=5)
    dup.register_agent("impl-1", call_cap=5)
    dup.close()
    left = spawn_on(dup_db, dup_project.id, "same-text")
    right = spawn_on(dup_db, dup_project.id, "same-text")
    left_out, left_err = left.communicate(timeout=20)
    right_out, right_err = right.communicate(timeout=20)
    assert left.returncode == 0, left_err
    assert right.returncode == 0, right_err
    assert left_out.startswith("OK") and right_out.startswith("OK")
    assert left_out.split()[1] == right_out.split()[1]
    verify = Store(dup_db)
    assert len(verify.search_context(dup_project.id, "same-text")) == 1
    verify.close()


def spawn_on(db: Path, project_id: int, content: str) -> subprocess.Popen[str]:
    return subprocess.Popen(
        [sys.executable, "-c", _CAP_WORKER, str(db), str(project_id), "impl-1", content],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )


def test_register_cannot_loosen_caps_and_unknown_agents_cannot_spend(store):
    store.register_agent("impl-1", token_cap=5, call_cap=2)
    store.register_agent("impl-1", token_cap=None, call_cap=None)
    store.register_agent("impl-1", token_cap=9, call_cap=1)
    agent = next(item for item in store.list_agents() if item.id == "impl-1")
    assert agent.token_cap == 5
    assert agent.call_cap == 1

    project = store.create_project("capped", mission_call_cap=10, mission_token_cap=100)
    with pytest.raises(StoreError, match="not registered"):
        store.save_context(project.id, "k", "hello", author="ghost")
    assert store.search_context(project.id, "hello") == []
    calls = store._conn.execute(
        "SELECT calls_used FROM projects WHERE id=?", (project.id,)
    ).fetchone()["calls_used"]
    assert calls == 0


def test_blank_author_cannot_spend_a_capped_mission(store):
    project = store.create_project("capped", mission_call_cap=5)
    for author in ("", "   "):
        with pytest.raises(StoreError, match="registered agent_id"):
            store.save_context(project.id, "k", "anon-post", author=author)
    assert store.search_context(project.id, "anon-post") == []
    calls = store._conn.execute(
        "SELECT calls_used FROM projects WHERE id=?", (project.id,)
    ).fetchone()["calls_used"]
    assert calls == 0
    open_project = store.create_project("uncapped")
    saved = store.save_context(open_project.id, "note", "still-ok", author="")
    assert saved.content == "still-ok"


def test_claim_does_not_mint_an_uncapped_agent(store):
    project = store.create_project("capped", mission_token_cap=100)
    task = store.create_task(project.id, "slice")
    with pytest.raises(StoreError, match="not registered"):
        store.claim_task(task.id, "ghost")
    assert store.get_task(task.id).status == "open"
    assert store.get_task(task.id).claimed_by is None
    assert all(agent.id != "ghost" for agent in store.list_agents())
    with pytest.raises(StoreError, match="not registered"):
        store.save_context(project.id, "k", "ghost-post", author="ghost")
    assert store.search_context(project.id, "ghost-post") == []
    calls = store._conn.execute(
        "SELECT calls_used FROM projects WHERE id=?", (project.id,)
    ).fetchone()["calls_used"]
    assert calls == 0
    # Uncapped missions still let an unregistered worker claim a slice.
    open_project = store.create_project("uncapped")
    open_task = store.create_task(open_project.id, "free")
    claimed = store.claim_task(open_task.id, "ghost")
    assert claimed.claimed_by == "ghost"
    assert all(agent.id != "ghost" for agent in store.list_agents())


def test_stale_passing_check_cannot_complete_the_next_iteration(store):
    _project, task = _project_with_task(store)
    store.claim_task(task.id, "impl-1")
    store.record_check(task.id, "python -c pass", 0, "ok", "", 0.01)

    def bump_iteration() -> None:
        store._conn.execute(
            "UPDATE tasks SET iteration=iteration+1 WHERE id=?", (task.id,)
        )

    store._before_terminal_write = bump_iteration
    try:
        with pytest.raises(StoreError, match="CHECK_REQUIRED"):
            store.complete_task(task.id, "impl-1", summary="stale", require_check=True)
    finally:
        del store._before_terminal_write
    current = store.get_task(task.id)
    assert current.status != "done"
    assert current.iteration == 0


def test_expired_or_foreign_claim_cannot_complete_or_check(store, tmp_path):
    project, task = _project_with_task(store)
    store.claim_task(task.id, "impl-1", lease_seconds=-5)
    with pytest.raises(StoreError, match="not actively claimed"):
        store.complete_task(task.id, "impl-1", summary="late")
    assert store.get_task(task.id).status != "done"

    other = store.create_task(project.id, "held")
    store.claim_task(other.id, "impl-1")
    with pytest.raises(StoreError, match="impl-1"):
        store.complete_task(other.id, "impl-2", summary="hijack")
    with pytest.raises(StoreError, match="impl-1"):
        store.assert_can_run_checks(other.id, "impl-2")
    store.assert_can_run_checks(other.id, "impl-1")

    expired = store.create_task(project.id, "expired")
    store.claim_task(expired.id, "impl-1", lease_seconds=-5)
    with pytest.raises(StoreError, match="lease expired"):
        store.assert_can_run_checks(expired.id, "impl-1")


def test_run_checks_hides_steering_secrets(tmp_path):
    os.environ["FORGESWARM_STEER_TOKEN"] = "super-secret-token"
    os.environ["FORGESWARM_DB"] = str(tmp_path / "swarm.db")
    try:
        child = scrubbed_child_env()
        assert "FORGESWARM_STEER_TOKEN" not in child
        assert "FORGESWARM_DB" not in child
        assert "super-secret-token" not in " ".join(child.values())

        server = create_server(db_path=tmp_path / "checks.db")
        import asyncio

        from mcp.shared.memory import create_connected_server_and_client_session

        async def body():
            async with create_connected_server_and_client_session(server._mcp_server) as session:
                project = await _call(session, "create_project", goal="g")
                plan = await _call(
                    session, "submit_plan", project_id=project["id"], tasks=[{"title": "verify"}]
                )
                task_id = plan["created_tasks"][0]["id"]
                await _call(session, "claim_task", task_id=task_id, agent_id="impl-1")
                result = await _call(
                    session,
                    "run_checks",
                    task_id=task_id,
                    command=(
                        "python -c \"import os; "
                        "print(os.environ.get('FORGESWARM_STEER_TOKEN', '')); "
                        "print(os.environ.get('FORGESWARM_DB', ''))\""
                    ),
                    cwd=str(tmp_path),
                    agent_id="impl-1",
                )
                assert result["passed"] is True
                assert "super-secret-token" not in result["stdout"]
                assert str(tmp_path / "checks.db") not in result["stdout"]
                rejected = await session.call_tool(
                    "run_checks",
                    {
                        "task_id": task_id,
                        "command": "python -c \"print('no')\"",
                        "cwd": str(tmp_path),
                        "agent_id": "impl-2",
                    },
                )
                assert rejected.isError
                assert "impl-1" in rejected.content[0].text

        asyncio.run(body())
    finally:
        os.environ.pop("FORGESWARM_STEER_TOKEN", None)
        os.environ.pop("FORGESWARM_DB", None)


async def _call(session, tool, **kwargs):
    import json

    result = await session.call_tool(tool, kwargs)
    assert not result.isError, result.content
    structured = result.structuredContent
    if structured is not None:
        return structured["result"] if set(structured.keys()) == {"result"} else structured
    return json.loads(result.content[0].text)


def test_db_file_is_user_private(tmp_path):
    if os.name != "posix":
        pytest.skip("POSIX permission bits")
    path = tmp_path / "private.db"
    saved = Store(path)
    saved.create_project("perm")
    saved.close()
    assert stat.S_IMODE(path.stat().st_mode) == 0o600


def test_steer_token_file_and_compare_digest(tmp_path, monkeypatch):
    monkeypatch.delenv("FORGESWARM_STEER_TOKEN", raising=False)
    monkeypatch.delenv("FORGESWARM_STEER_TOKEN_FILE", raising=False)
    token_file = tmp_path / "steer.token"
    token_file.write_text("file-token\n", encoding="utf-8")
    assert resolve_token(str(token_file)) == "file-token"
    assert bearer_matches("Bearer file-token", "file-token") is True
    assert bearer_matches("Bearer file-token-x", "file-token") is False
    assert bearer_matches(None, "file-token") is False
    configure_token("held")
    try:
        from forgeswarm.steering import expected_token

        assert expected_token() == "held"
    finally:
        configure_token(None)
        # Leave the module ready to read the environment again for other tests.
        import forgeswarm.steering as steering

        steering._token_configured = False
        steering._configured_token = None


def test_reopen_refuses_done_tasks(store):
    _project, task = _project_with_task(store)
    store.claim_task(task.id, "impl-1")
    store.record_check(task.id, "python -c pass", 0, "ok", "", 0.01)
    # Direct completion requires an active claim; the check above does not end it.
    store.complete_task(task.id, "impl-1", summary="finished")
    with pytest.raises(StoreError, match="only early_stopped"):
        store.reopen_slice(store.get_task(task.id).project_id, task.id)
    assert store.get_task(task.id).status == "done"
