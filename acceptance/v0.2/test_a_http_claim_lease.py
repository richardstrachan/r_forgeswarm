"""v0.2 acceptance A: HTTP claim races, shared SQLite, leases, non-holders.

These behaviors are already implemented on the v0.1 baseline. A structured
error is a completed MCP tool result with `isError` set and a non-empty
payload, not a dropped connection.
"""

from __future__ import annotations

import asyncio
import sqlite3
import subprocess
import sys
from contextlib import AsyncExitStack
from pathlib import Path

from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client

from forgeswarm.store import Store
from support import call, http_mcp_session, start_http_server, tool_payload, tool_text

_WORKER = """
import sys
from forgeswarm.store import Store, StoreError

db, task_id, agent = sys.argv[1], int(sys.argv[2]), sys.argv[3]
store = Store(db)
try:
    task = store.claim_task(task_id, agent)
except StoreError as exc:
    print("ERR", exc)
else:
    print("WIN", task.claimed_by)
finally:
    store.close()
"""


def test_two_http_clients_initialize_and_list_tools(tmp_path: Path):
    db_path = tmp_path / "swarm.db"

    async def body(mcp_url: str) -> None:
        async def names() -> list[str]:
            async with http_mcp_session(mcp_url) as session:
                listed = await session.list_tools()
                return sorted(tool.name for tool in listed.tools)

        left, right = await asyncio.gather(names(), names())
        assert left == right
        assert "claim_task" in left
        assert "list_tasks" in left
        assert len(left) >= 24

    with start_http_server(db_path) as server:
        asyncio.run(body(server.mcp_url))


def test_eight_concurrent_http_claims_one_winner(tmp_path: Path):
    db_path = tmp_path / "swarm.db"

    async def body(mcp_url: str) -> None:
        async with http_mcp_session(mcp_url) as session:
            project = await call(session, "create_project", goal="race", constraints="one winner")
            plan = await call(
                session,
                "submit_plan",
                project_id=project["id"],
                tasks=[{"title": "only slice"}],
            )
            task_id = plan["created_tasks"][0]["id"]

        async with AsyncExitStack() as stack:
            sessions = []
            for _ in range(8):
                read, write, _sid = await stack.enter_async_context(streamable_http_client(mcp_url))
                session = await stack.enter_async_context(ClientSession(read, write))
                await session.initialize()
                sessions.append(session)
            results = await asyncio.gather(
                *[
                    session.call_tool(
                        "claim_task", {"task_id": task_id, "agent_id": f"racer-{index}"}
                    )
                    for index, session in enumerate(sessions)
                ]
            )

        winners = [result for result in results if not result.isError]
        errors = [result for result in results if result.isError]
        assert len(winners) == 1, [tool_text(result)[:200] for result in results]
        assert len(errors) == 7
        for error in errors:
            text = tool_text(error)
            assert text, "claim loser must return a structured tool error"
            assert "Task" in text or result_has_code(error)
        winner = tool_payload(winners[0])
        assert winner["status"] == "claimed"
        assert winner["id"] == task_id
        assert winner["claimed_by"].startswith("racer-")

    with start_http_server(db_path) as server:
        asyncio.run(body(server.mcp_url))


def result_has_code(result) -> bool:
    structured = result.structuredContent
    return isinstance(structured, dict) and "code" in structured


def test_two_processes_share_sqlite_wal(tmp_path: Path):
    db_path = tmp_path / "shared.db"
    store = Store(db_path)
    project = store.create_project("shared wal")
    task = store.create_task(project.id, "one claim")
    task_id = task.id
    store.close()

    def spawn(agent: str) -> subprocess.Popen[str]:
        return subprocess.Popen(
            [sys.executable, "-c", _WORKER, str(db_path), str(task_id), agent],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )

    first = spawn("proc-a")
    second = spawn("proc-b")
    out_a, err_a = first.communicate(timeout=20)
    out_b, err_b = second.communicate(timeout=20)
    assert first.returncode == 0, err_a
    assert second.returncode == 0, err_b
    lines = [out_a.strip(), out_b.strip()]
    wins = [line for line in lines if line.startswith("WIN")]
    losses = [line for line in lines if line.startswith("ERR")]
    assert len(wins) == 1, lines
    assert len(losses) == 1, lines

    check = sqlite3.connect(db_path)
    mode = check.execute("PRAGMA journal_mode").fetchone()[0]
    row = check.execute("SELECT status, claimed_by FROM tasks WHERE id=?", (task_id,)).fetchone()
    check.close()
    assert str(mode).lower() == "wal"
    assert row[0] == "claimed"
    assert row[1] in {"proc-a", "proc-b"}
    assert wins[0].endswith(row[1])


def test_expired_lease_returns_task_to_ready_board(tmp_path: Path):
    db_path = tmp_path / "swarm.db"

    async def body(mcp_url: str) -> None:
        async with http_mcp_session(mcp_url) as session:
            project = await call(session, "create_project", goal="lease", constraints="expire")
            plan = await call(
                session,
                "submit_plan",
                project_id=project["id"],
                tasks=[{"title": "leased"}],
            )
            task_id = plan["created_tasks"][0]["id"]
            await call(session, "claim_task", task_id=task_id, agent_id="agent-a", lease_seconds=-5)
            ready = await call(session, "list_tasks", project_id=project["id"], ready_only=True)
            ids = [task["id"] for task in ready]
            assert ids == [task_id]
            assert ready[0]["status"] == "open"
            assert ready[0]["claimed_by"] is None
            taken = await call(session, "claim_task", task_id=task_id, agent_id="agent-b")
            assert taken["claimed_by"] == "agent-b"
            assert taken["status"] == "claimed"

    with start_http_server(db_path) as server:
        asyncio.run(body(server.mcp_url))


def test_non_holder_mutations_rejected(tmp_path: Path):
    db_path = tmp_path / "swarm.db"

    async def body(mcp_url: str) -> None:
        async with http_mcp_session(mcp_url) as session:
            project = await call(session, "create_project", goal="holder", constraints="exclusive")
            plan = await call(
                session,
                "submit_plan",
                project_id=project["id"],
                tasks=[{"title": "held"}],
            )
            task_id = plan["created_tasks"][0]["id"]
            await call(session, "claim_task", task_id=task_id, agent_id="agent-a")
            for tool, args in (
                ("update_task", {"task_id": task_id, "agent_id": "agent-b", "status": "in_progress"}),
                ("complete_task", {"task_id": task_id, "agent_id": "agent-b", "summary": "hijack"}),
                ("submit_for_review", {"task_id": task_id, "agent_id": "agent-b", "content": "hijack"}),
            ):
                rejected = await session.call_tool(tool, args)
                assert rejected.isError, tool
                assert tool_text(rejected), tool
                assert "agent-a" in tool_text(rejected)
            updated = await call(
                session,
                "update_task",
                task_id=task_id,
                agent_id="agent-a",
                status="in_progress",
            )
            assert updated["status"] == "in_progress"
            assert updated["claimed_by"] == "agent-a"

    with start_http_server(db_path) as server:
        asyncio.run(body(server.mcp_url))
