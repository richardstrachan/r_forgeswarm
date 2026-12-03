"""v0.4 acceptance F: backward compatibility (§8)."""

from __future__ import annotations

import asyncio
import hashlib
import os
import sqlite3
import subprocess
import sys
from pathlib import Path

from contract import (
    BASE_COMMIT,
    NEW_TABLES,
    V02_MANIFEST_SHA256,
    V03_MANIFEST_SHA256,
    V03_TABLES,
    V03_TOOL_SCHEMA,
    V03_TOOLS,
    V04_TOOL_SCHEMA,
    V04_TOOLS,
)
from support import (
    call,
    create_project,
    http_mcp_session,
    plan_tasks,
    register_donor,
    repo_root,
    start_http_server,
)


def test_f01_frozen_trees_and_manifest_pins() -> None:
    root = repo_root()
    diff = subprocess.run(
        [
            "git",
            "diff",
            "--name-only",
            BASE_COMMIT,
            "--",
            "tests",
            "acceptance/v0.2",
            "acceptance/v0.3",
        ],
        cwd=root,
        check=False,
        capture_output=True,
        text=True,
    )
    assert diff.returncode == 0, diff.stderr
    assert diff.stdout.strip() == ""
    v02 = (root / "acceptance/v0.2/MANIFEST.sha256").read_bytes()
    v03 = (root / "acceptance/v0.3/MANIFEST.sha256").read_bytes()
    assert hashlib.sha256(v02).hexdigest() == V02_MANIFEST_SHA256
    assert hashlib.sha256(v03).hexdigest() == V03_MANIFEST_SHA256


def test_f02_manifest_covers_the_oracle() -> None:
    root = repo_root()
    manifest = root / "acceptance" / "v0.4" / "MANIFEST.sha256"
    lines = [line for line in manifest.read_text(encoding="utf-8").splitlines() if line]
    recorded = []
    for line in lines:
        digest, rel = line.split("  ", 1)
        recorded.append(rel)
        assert hashlib.sha256((root / rel).read_bytes()).hexdigest() == digest
        assert b"\r" not in (root / rel).read_bytes()
    folder = root / "acceptance" / "v0.4"
    on_disk = sorted(
        f"acceptance/v0.4/{path.name}"
        for path in folder.iterdir()
        if path.is_file() and path.name != "MANIFEST.sha256"
    )
    assert recorded == sorted(recorded)
    assert recorded == on_disk


def test_f03_v03_database_migrates_in_place(tmp_path: Path) -> None:
    asyncio.run(_f03(tmp_path))


async def _f03(tmp_path: Path) -> None:
    db = tmp_path / "swarm.db"
    with start_http_server(db) as server:
        async with http_mcp_session(server.mcp_url) as session:
            project = await create_project(session, "migrate-me")
            donor = await register_donor(session, "worker", capabilities=["build"])
            created = await plan_tasks(
                session,
                project["id"],
                [
                    {"title": "base", "role": "implementer"},
                    {"title": "next", "role": "implementer", "depends_on": [0]},
                ],
            )
            await call(session, "claim_task", task_id=created[0]["id"], agent_id="worker")
            await call(
                session,
                "save_context",
                project_id=project["id"],
                key="k",
                content="v",
                agent_id="worker",
            )
            await call(
                session,
                "record_decision",
                project_id=project["id"],
                decision="ship",
                agent_id="worker",
            )
            submission = await call(
                session,
                "submit_for_review",
                task_id=created[0]["id"],
                agent_id="worker",
                content="diff",
            )
            await call(session, "register_agent", agent_id="reviewer", role="reviewer")
            await call(
                session,
                "run_checks",
                task_id=created[0]["id"],
                command='python -c "print(1)"',
                cwd=str(tmp_path),
                agent_id="worker",
            )
            await call(
                session,
                "post_review",
                submission_id=submission["id"],
                agent_id="reviewer",
                verdict="request_changes",
                comments="more",
            )
            discussion = await call(
                session,
                "open_discussion",
                project_id=project["id"],
                topic="scope",
                agent_id="worker",
            )
            await call(
                session,
                "post_to_discussion",
                discussion_id=discussion["id"],
                agent_id="worker",
                position="keep",
            )
            proposal = await call(
                session,
                "create_proposal",
                project_id=project["id"],
                agent_id="worker",
                kind="note",
                payload={"text": "note"},
            )
            await call(
                session,
                "cast_vote",
                proposal_id=proposal["id"],
                agent_id="worker",
                secret=donor["secret"],
                choice="no",
            )
            await call(
                session,
                "artifact_put",
                project_id=project["id"],
                name="a.txt",
                content_b64="YQ==",
                agent_id="worker",
            )
    conn = sqlite3.connect(db)
    try:
        before = {
            table: conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
            for table in V03_TABLES
        }
        goal = conn.execute("SELECT goal FROM projects").fetchone()[0]
    finally:
        conn.close()
    assert before["projects"] == 1
    assert goal == "migrate-me"
    with start_http_server(db):
        pass
    conn = sqlite3.connect(db)
    try:
        integrity = conn.execute("PRAGMA integrity_check").fetchone()[0]
        assert integrity == "ok"
        names = {
            row[0]
            for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            ).fetchall()
        }
        for table in NEW_TABLES:
            assert table in names, table
        for table in V03_TABLES:
            assert conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0] == before[table]
        assert conn.execute("SELECT goal FROM projects").fetchone()[0] == goal
        columns = {
            row[1]
            for row in conn.execute("PRAGMA table_info(projects)").fetchall()
        }
        assert "routing_enabled" in columns
        assert conn.execute("SELECT routing_enabled FROM projects").fetchone()[0] == 0
        assert "planned_by" in {
            row[1] for row in conn.execute("PRAGMA table_info(tasks)").fetchall()
        }
        assert conn.execute("SELECT planned_by FROM tasks").fetchone()[0] == ""
        assert "tier_source" in {
            row[1] for row in conn.execute("PRAGMA table_info(donors)").fetchall()
        }
        assert conn.execute("SELECT tier_source FROM donors").fetchone()[0] == "default"
    finally:
        conn.close()


def test_f04_tool_list_is_v03_plus_seven(tmp_path: Path) -> None:
    asyncio.run(_f04(tmp_path))


async def _f04(tmp_path: Path) -> None:
    with start_http_server(tmp_path / "swarm.db") as server:
        async with http_mcp_session(server.mcp_url) as session:
            listed = await session.list_tools()
    by_name = {tool.name: tool for tool in listed.tools}
    assert sorted(by_name) == sorted(V03_TOOLS + V04_TOOLS)
    for name, (required, props) in V03_TOOL_SCHEMA.items():
        schema = by_name[name].inputSchema
        assert sorted(schema.get("required") or []) == sorted(required), name
        assert sorted((schema.get("properties") or {}).keys()) == sorted(props), name
    submit = by_name["submit_plan"].inputSchema
    assert "agent_id" not in (submit.get("required") or [])
    for name, (required, props) in V04_TOOL_SCHEMA.items():
        schema = by_name[name].inputSchema
        assert sorted(schema.get("required") or []) == sorted(required), name
        assert sorted((schema.get("properties") or {}).keys()) == sorted(props), name


def _suite(path: str) -> subprocess.CompletedProcess[str]:
    """Run one frozen suite in its own process so its ``contract`` is not shadowed."""
    env = os.environ.copy()
    env.pop("PYTHONPATH", None)
    return subprocess.run(
        [sys.executable, "-m", "pytest", path, "-q", "--tb=line", "-p", "no:cacheprovider"],
        cwd=repo_root(),
        env=env,
        check=False,
        capture_output=True,
        text=True,
    )


def test_f05_v02_and_v03_suites_stay_green() -> None:
    v02 = _suite("acceptance/v0.2")
    assert v02.returncode == 0, (v02.stdout + v02.stderr)[-4000:]
    v03 = _suite("acceptance/v0.3")
    assert v03.returncode == 0, (v03.stdout + v03.stderr)[-4000:]
    assert "25 passed" in v02.stdout
    assert "45 passed" in v03.stdout
