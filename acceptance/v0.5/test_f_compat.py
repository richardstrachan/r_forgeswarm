"""v0.5 acceptance F: backward compatibility (§8, §12)."""

from __future__ import annotations

import asyncio
import os
import sqlite3
import subprocess
import sys
from pathlib import Path

from contract import (
    BASE_COMMIT,
    FED_ENV_VARS,
    FEDERATION_DISABLED,
    LEASE_ENFORCED,
    PRIOR_TABLES,
    PUBLISHED_SPEC_SHA256,
    V03_TOOL_SCHEMA,
    V03_TOOLS,
    V04_TASK_COLUMNS,
    V04_TOOL_SCHEMA,
    V04_TOOLS,
    V05_PROJECT_COLUMNS,
    V05_TABLES,
    V05_TASK_COLUMNS,
    V05_TOOL_SCHEMA,
    V05_TOOLS,
)
from support import (
    advance,
    assert_http_code,
    call,
    columns,
    count_rows,
    create_project,
    fetchall,
    http_mcp_session,
    http_request,
    plan_tasks,
    register_donor,
    repo_root,
    run_cli,
    start_http_server,
    table_names,
    write_key,
    _clean_env,
)


def _suite(path: str) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    env.pop("PYTHONPATH", None)
    for name in FED_ENV_VARS:
        env.pop(name, None)
    return subprocess.run(
        [sys.executable, "-m", "pytest", path, "-q", "--tb=line", "-p", "no:cacheprovider"],
        cwd=repo_root(),
        env=env,
        check=False,
        capture_output=True,
        text=True,
    )


def test_f01_frozen_suites_stay_green() -> None:
    suites = ("tests", "acceptance/v0.2", "acceptance/v0.3", "acceptance/v0.4")
    for path in suites:
        result = _suite(path)
        assert result.returncode == 0, path + "\n" + (result.stdout + result.stderr)[-4000:]


def test_f02_manifests_and_diff_are_clean() -> None:
    root = repo_root()
    for version, count in (("v0.2", 12), ("v0.3", 11), ("v0.4", 14)):
        manifest = root / "acceptance" / version / "MANIFEST.sha256"
        checked = subprocess.run(
            ["sha256sum", "-c", str(manifest)],
            cwd=root,
            check=False,
            capture_output=True,
            text=True,
        )
        assert checked.returncode == 0, checked.stdout + checked.stderr
        ok = [line for line in checked.stdout.splitlines() if line.endswith(": OK")]
        assert len(ok) == count
    diff = subprocess.run(
        ["git", "diff", "--name-only", BASE_COMMIT, "--", "tests", "acceptance/v0.2", "acceptance/v0.3", "acceptance/v0.4"],
        cwd=root,
        check=False,
        capture_output=True,
        text=True,
    )
    assert diff.returncode == 0, diff.stderr
    assert diff.stdout.strip() == ""
    spec = (root / "acceptance/v0.5/SPEC.md").read_bytes()
    import hashlib

    assert hashlib.sha256(spec).hexdigest() == PUBLISHED_SPEC_SHA256


def test_f03_tool_registration_is_conditional(tmp_path: Path) -> None:
    asyncio.run(_f03(tmp_path))


def _assert_schema(tool, required, props) -> None:
    schema = tool.inputSchema
    assert sorted(schema.get("required") or []) == sorted(required), tool.name
    assert sorted((schema.get("properties") or {}).keys()) == sorted(props), tool.name


async def _f03(tmp_path: Path) -> None:
    with start_http_server(tmp_path / "off.db", mode="off") as server:
        async with http_mcp_session(server.mcp_url) as session:
            listed = await session.list_tools()
    by_name = {tool.name: tool for tool in listed.tools}
    assert sorted(by_name) == sorted(V03_TOOLS + V04_TOOLS)
    for name, (required, props) in {**V03_TOOL_SCHEMA, **V04_TOOL_SCHEMA}.items():
        _assert_schema(by_name[name], required, props)
    for mode in ("optional", "required"):
        with start_http_server(tmp_path / f"{mode}.db", mode=mode) as server:
            async with http_mcp_session(
                server.mcp_url, headers={"Authorization": f"Bearer {server.token}"}
            ) as session:
                listed = await session.list_tools()
        by_name = {tool.name: tool for tool in listed.tools}
        assert sorted(by_name) == sorted(V03_TOOLS + V04_TOOLS + V05_TOOLS)
        expected = {**V03_TOOL_SCHEMA, **V04_TOOL_SCHEMA}
        for name, (required, props) in expected.items():
            props = list(props)
            if name in LEASE_ENFORCED:
                props = props + ["lease_token"]
            _assert_schema(by_name[name], required, props)
        for name, (required, props) in V05_TOOL_SCHEMA.items():
            _assert_schema(by_name[name], required, props)
        for name in by_name:
            properties = set((by_name[name].inputSchema.get("properties") or {}))
            if "lease_token" in properties:
                assert name in LEASE_ENFORCED


def test_f04_v04_database_gains_only_new_columns(tmp_path: Path) -> None:
    asyncio.run(_f04(tmp_path))


async def _f04(tmp_path: Path) -> None:
    db = tmp_path / "swarm.db"
    with start_http_server(db, mode="off") as server:
        async with http_mcp_session(server.mcp_url) as session:
            project = await create_project(session, "migrate")
            await register_donor(session, "worker", capabilities=["build"])
            await plan_tasks(session, project["id"], [{"title": "slice", "role": "implementer"}])
    before = {table: count_rows(db, table) for table in PRIOR_TABLES}
    with start_http_server(db, mode="off"):
        pass
    conn = sqlite3.connect(db)
    try:
        assert conn.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
    finally:
        conn.close()
    names = table_names(db)
    for table in V05_TABLES:
        assert table in names
    for table in PRIOR_TABLES:
        assert count_rows(db, table) == before[table]
    assert fetchall(db, "SELECT federation_required FROM projects")[0]["federation_required"] == 0
    row = fetchall(db, "SELECT lease_iteration, lease_jti FROM tasks")[0]
    assert row["lease_iteration"] == 0
    assert row["lease_jti"] is None
    with start_http_server(db, mode="off"):
        pass
    assert {table: count_rows(db, table) for table in PRIOR_TABLES} == before
    assert conn_ok(db)


def conn_ok(db: Path) -> bool:
    conn = sqlite3.connect(db)
    try:
        return conn.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
    finally:
        conn.close()


def test_f05_mode_off_refuses_new_routes(tmp_path: Path) -> None:
    asyncio.run(_f05(tmp_path))


async def _f05(tmp_path: Path) -> None:
    db = tmp_path / "swarm.db"
    with start_http_server(db, mode="off") as server:
        missing = http_request(server.base_url, "POST", "/steer/invites", json_body={})
        assert_http_code(missing, 401, "UNAUTHORIZED")
        for path, method, body in (
            ("/steer/invites", "POST", {}),
            ("/steer/donor-revoke", "POST", {"agent_id": "a"}),
            ("/steer/donor-restore", "POST", {"agent_id": "a"}),
            ("/steer/donor-rate", "POST", {"agent_id": "a"}),
            ("/steer/federation", "POST", {"project_id": 1, "federation_required": 1}),
            ("/steer/federation/verify", "GET", None),
        ):
            response = http_request(
                server.base_url,
                method,
                path,
                token=server.token,
                json_body=body,
            )
            assert_http_code(response, 409, FEDERATION_DISABLED)
        enroll = http_request(
            server.base_url,
            "POST",
            "/api/enroll",
            json_body={"invite_token": "x", "agent_id": "a"},
        )
        assert_http_code(enroll, 409, FEDERATION_DISABLED)
        async with http_mcp_session(
            server.mcp_url,
            headers={"Authorization": "Bearer nope", "X-FS-Agent": "donor-a"},
        ) as session:
            listed = await session.list_tools()
        assert len(listed.tools) == 46
        async with http_mcp_session(server.mcp_url) as session:
            project = await create_project(session, "plain")
            await register_donor(session, "worker")
            created = await plan_tasks(session, project["id"], [{"title": "slice", "role": "any"}])
            await call(session, "claim_task", task_id=created[0]["id"], agent_id="worker")
    for table in V05_TABLES:
        if table in table_names(db):
            assert count_rows(db, table) == 0


def test_f06_claim_cycle_keeps_v04_columns(tmp_path: Path) -> None:
    asyncio.run(_f06(tmp_path))


async def _f06(tmp_path: Path) -> None:
    db = tmp_path / "swarm.db"
    with start_http_server(db, mode="off") as server:
        async with http_mcp_session(server.mcp_url) as session:
            project = await create_project(session, "cycle")
            await register_donor(session, "worker")
            await call(session, "register_agent", agent_id="reviewer", role="reviewer")
            created = await plan_tasks(session, project["id"], [{"title": "slice", "role": "any"}])
            task_id = created[0]["id"]
            claimed = await call(
                session, "claim_task", task_id=task_id, agent_id="worker", lease_seconds=30
            )
            assert claimed["claimed_by"] == "worker"
            assert claimed["status"] == "claimed"
            exp = fetchall(db, "SELECT lease_expires_at FROM tasks")[0]["lease_expires_at"]
            from support import iso_unix

            advance(server, iso_unix(exp) - server.hub_unix + 1)
            await call(session, "list_tasks", project_id=project["id"])
            released = fetchall(db, "SELECT status, claimed_by, lease_expires_at FROM tasks")[0]
            assert released["status"] == "open"
            assert released["claimed_by"] is None
            assert released["lease_expires_at"] is None
            await call(session, "claim_task", task_id=task_id, agent_id="worker")
            submitted = await call(
                session,
                "submit_for_review",
                task_id=task_id,
                agent_id="worker",
                content="diff",
            )
            assert fetchall(db, "SELECT status, claimed_by FROM tasks")[0]["status"] == "in_review"
            await call(
                session,
                "post_review",
                submission_id=submitted["id"],
                agent_id="reviewer",
                verdict="request_changes",
                comments="more",
            )
            final = fetchall(db, "SELECT * FROM tasks")[0]
    assert set(columns(db, "tasks")) == set(V04_TASK_COLUMNS + V05_TASK_COLUMNS)
    assert set(columns(db, "projects")) == set(
        [row for row in columns(db, "projects") if row not in V05_PROJECT_COLUMNS] + list(V05_PROJECT_COLUMNS)
    )
    assert final["status"] == "in_progress"
    assert final["claimed_by"] == "worker"
    assert final["iteration"] == 1
    assert "federation_required" in columns(db, "projects")


def test_f07_startup_failures(tmp_path: Path) -> None:
    base = [
        sys.executable,
        "-m",
        "forgeswarm",
        "--transport",
        "http",
        "--host",
        "127.0.0.1",
        "--port",
        "0",
        "--db",
        str(tmp_path / "swarm.db"),
    ]
    env = _clean_env({"FORGESWARM_FEDERATION_MODE": "required", "FORGESWARM_TEST_MODE": "1"})
    code, output = run_cli(base, env)
    assert code == 2
    assert output.splitlines()[0].startswith("FEDERATION_KEY_MISSING")

    short = write_key(tmp_path, b"\x11" * 32)
    short.write_text("abcd\n", encoding="ascii")
    env = _clean_env(
        {
            "FORGESWARM_FEDERATION_MODE": "optional",
            "FORGESWARM_FEDERATION_KEY_FILE": str(short),
            "FORGESWARM_TEST_MODE": "1",
        }
    )
    code, output = run_cli(base, env)
    assert code == 2
    assert "CONFIG_INVALID" in output.splitlines()[0]

    bad = write_key(tmp_path, b"\x22" * 32)
    bad.write_text(("zz" * 32) + "\n", encoding="ascii")
    os_chmod(bad, 0o600)
    env["FORGESWARM_FEDERATION_KEY_FILE"] = str(bad)
    code, output = run_cli(base, env)
    assert code == 2
    assert "CONFIG_INVALID" in output.splitlines()[0]

    if os.name == "posix":
        loose = write_key(tmp_path, b"\x33" * 32, mode=0o644)
        env["FORGESWARM_FEDERATION_KEY_FILE"] = str(loose)
        code, output = run_cli(base, env)
        assert code == 2
        assert "CONFIG_INVALID" in output.splitlines()[0]

    stdio = [
        sys.executable,
        "-m",
        "forgeswarm",
        "--transport",
        "stdio",
        "--db",
        str(tmp_path / "stdio.db"),
    ]
    key = write_key(tmp_path, b"\x44" * 32)
    env = _clean_env(
        {
            "FORGESWARM_FEDERATION_MODE": "optional",
            "FORGESWARM_FEDERATION_KEY_FILE": str(key),
        }
    )
    code, output = run_cli(stdio, env)
    assert code == 2
    assert "CONFIG_INVALID" in output.splitlines()[0]

    env = _clean_env({"FORGESWARM_FEDERATION_MODE": "on", "FORGESWARM_FEDERATION_KEY_FILE": str(key)})
    code, output = run_cli(base, env)
    assert code == 2
    assert "CONFIG_INVALID" in output.splitlines()[0]


def os_chmod(path: Path, mode: int) -> None:
    import os

    os.chmod(path, mode)


def test_f08_dependencies_and_no_cryptography_import() -> None:
    import tomllib

    with (repo_root() / "pyproject.toml").open("rb") as handle:
        project = tomllib.load(handle)
    assert project["project"]["dependencies"] == ["mcp>=1.10.0,<2", "pydantic>=2.7"]
    for path in (repo_root() / "src").rglob("*.py"):
        text = path.read_text(encoding="utf-8")
        assert "import cryptography" not in text
        assert "from cryptography" not in text
