"""ForgeSwarm v0.5.1 security hardening.

Covers run_checks env scrubbing and execution modes, donor attribution on
lease rejections, rejection counters that survive a hub restart, and
update_task keeping a longer lease.
"""

from __future__ import annotations

import asyncio
import os
import shlex
import sqlite3
import sys
from datetime import datetime
from pathlib import Path

import pytest

from forgeswarm.federation import ConfigError, Federation, load_config
from forgeswarm.server import create_server
from forgeswarm.store import Store
from forgeswarm.tools.checks import (
    _argv_points_at_secret,
    _sandbox_violation,
    review_under_checks_mode,
    scrubbed_child_env,
)


def _acceptance():
    root = Path(__file__).resolve().parents[1] / "acceptance" / "v0.5"
    if str(root) not in sys.path:
        sys.path.insert(0, str(root))
    import support

    return support


def _unix(text: str) -> int:
    return int(datetime.fromisoformat(text).timestamp())


async def _call(session, tool, **kwargs):
    import json

    result = await session.call_tool(tool, kwargs)
    assert not result.isError, result.content
    structured = result.structuredContent
    if structured is not None:
        return structured["result"] if set(structured.keys()) == {"result"} else structured
    return json.loads(result.content[0].text)


async def _prepare(session) -> int:
    project = await _call(session, "create_project", goal="g", constraints="")
    plan = await _call(
        session, "submit_plan", project_id=project["id"], tasks=[{"title": "verify"}]
    )
    task_id = plan["created_tasks"][0]["id"]
    await _call(session, "claim_task", task_id=task_id, agent_id="impl-1")
    return task_id


def _hub(args: list[str], env: dict[str, str]) -> tuple[int | None, str]:
    return _acceptance().run_cli(args, env, timeout=8)


def _cli(tmp_path: Path, extra: dict[str, str]) -> tuple[int | None, str]:
    support = _acceptance()
    env = support._clean_env({"FORGESWARM_STEER_TOKEN": "t", "FORGESWARM_TEST_MODE": "1", **extra})
    return _hub(
        [
            sys.executable,
            "-m",
            "forgeswarm",
            "--transport",
            "http",
            "--port",
            "0",
            "--db",
            str(tmp_path / "hub.db"),
        ],
        env,
    )


def test_scrubbed_child_env_drops_every_forgeswarm_variable(monkeypatch, tmp_path: Path) -> None:
    token_file = tmp_path / "steer.token"
    token_file.write_text("file-token-value\n", encoding="utf-8")
    key_file = tmp_path / "federation.key"
    key_file.write_text("ab" * 32 + "\n", encoding="ascii")
    monkeypatch.setenv("FORGESWARM_STEER_TOKEN", "super-secret-token")
    monkeypatch.setenv("FORGESWARM_STEER_TOKEN_FILE", str(token_file))
    monkeypatch.setenv("FORGESWARM_FEDERATION_KEY_FILE", str(key_file))
    monkeypatch.setenv("FORGESWARM_DB", str(tmp_path / "swarm.db"))
    monkeypatch.setenv("FORGESWARM_CUSTOM_SECRET", "custom-secret-value")
    child = scrubbed_child_env()
    blob = " ".join(child.values())
    for key in child:
        assert not key.upper().startswith("FORGESWARM_")
    for secret in (
        "super-secret-token",
        "file-token-value",
        "custom-secret-value",
        str(key_file),
        str(tmp_path / "swarm.db"),
    ):
        assert secret not in blob


def test_run_checks_child_cannot_read_hub_secrets(tmp_path: Path, monkeypatch) -> None:
    asyncio.run(_scrub_execution(tmp_path, monkeypatch))


async def _scrub_execution(tmp_path: Path, monkeypatch) -> None:
    token_file = tmp_path / "steer.token"
    token_file.write_text("file-token-value\n", encoding="utf-8")
    key_file = tmp_path / "federation.key"
    key_file.write_text("cd" * 32 + "\n", encoding="ascii")
    monkeypatch.setenv("FORGESWARM_STEER_TOKEN", "super-secret-token")
    monkeypatch.setenv("FORGESWARM_STEER_TOKEN_FILE", str(token_file))
    monkeypatch.setenv("FORGESWARM_FEDERATION_KEY_FILE", str(key_file))
    monkeypatch.setenv("FORGESWARM_DB", str(tmp_path / "swarm.db"))
    monkeypatch.setenv("FORGESWARM_CUSTOM_SECRET", "custom-secret-value")
    monkeypatch.delenv("FORGESWARM_CHECKS_MODE", raising=False)
    monkeypatch.delenv("FORGESWARM_FEDERATION_MODE", raising=False)
    server = create_server(db_path=tmp_path / "checks.db")
    from mcp.shared.memory import create_connected_server_and_client_session

    command = (
        "python -c \"import os; "
        "print(','.join(sorted(k for k in os.environ if k.upper().startswith('FORGESWARM_')))); "
        "print(os.environ.get('FORGESWARM_STEER_TOKEN', '')); "
        "print(os.environ.get('FORGESWARM_STEER_TOKEN_FILE', '')); "
        "print(os.environ.get('FORGESWARM_FEDERATION_KEY_FILE', '')); "
        "print(os.environ.get('FORGESWARM_CUSTOM_SECRET', ''))\""
    )
    async with create_connected_server_and_client_session(server._mcp_server) as session:
        task_id = await _prepare(session)
        result = await _call(
            session,
            "run_checks",
            task_id=task_id,
            command=command,
            cwd=str(tmp_path),
            agent_id="impl-1",
        )
    assert result["passed"] is True
    stdout = result["stdout"]
    assert "FORGESWARM_" not in stdout
    for secret in ("super-secret-token", "file-token-value", "custom-secret-value", "cd" * 32):
        assert secret not in stdout


def test_unknown_checks_mode_fails_closed_at_startup(tmp_path: Path) -> None:
    code, output = _cli(tmp_path, {"FORGESWARM_CHECKS_MODE": "remote"})
    assert code == 2
    assert output.splitlines()[0].startswith("CONFIG_INVALID")


def test_sandboxed_mode_requires_an_existing_directory(tmp_path: Path, monkeypatch) -> None:
    code, output = _cli(tmp_path, {"FORGESWARM_CHECKS_MODE": "sandboxed"})
    assert code == 2
    assert output.splitlines()[0].startswith("CHECKS_ROOT_MISSING")
    key = tmp_path / "not-a-dir"
    key.write_text("x", encoding="utf-8")
    code, output = _cli(
        tmp_path, {"FORGESWARM_CHECKS_MODE": "sandboxed", "FORGESWARM_CHECKS_ROOT": str(key)}
    )
    assert code == 2
    assert output.splitlines()[0].startswith("CHECKS_ROOT_MISSING")
    monkeypatch.setenv("FORGESWARM_CHECKS_MODE", "sandboxed")
    monkeypatch.delenv("FORGESWARM_CHECKS_ROOT", raising=False)
    monkeypatch.delenv("FORGESWARM_FEDERATION_MODE", raising=False)
    with pytest.raises(ConfigError) as caught:
        load_config("http")
    assert caught.value.line == "CHECKS_ROOT_MISSING"


def test_secret_argument_match_accepts_escaped_and_slash_spellings(tmp_path: Path, monkeypatch) -> None:
    raw = r"C:\keys\federation.key"
    monkeypatch.setenv("FORGESWARM_FEDERATION_KEY_FILE", raw)
    monkeypatch.delenv("FORGESWARM_STEER_TOKEN_FILE", raising=False)
    escaped = "print(open('C:\\\\keys\\\\federation.key').read())"
    assert _argv_points_at_secret(["python", escaped], tmp_path)
    assert _argv_points_at_secret(["python", "C:/keys/federation.key"], tmp_path)
    assert not _argv_points_at_secret(["python", "-c", "print(1)"], tmp_path)


def test_sandboxed_mode_rejects_parent_and_symlink_escapes(tmp_path: Path, monkeypatch) -> None:
    asyncio.run(_sandbox(tmp_path, monkeypatch))


async def _sandbox(tmp_path: Path, monkeypatch) -> None:
    root = tmp_path / "jail"
    work = root / "work"
    outside = tmp_path / "outside"
    work.mkdir(parents=True)
    outside.mkdir()
    monkeypatch.setenv("FORGESWARM_CHECKS_MODE", "sandboxed")
    monkeypatch.setenv("FORGESWARM_CHECKS_ROOT", str(root))
    monkeypatch.delenv("FORGESWARM_FEDERATION_MODE", raising=False)
    key = tmp_path / "federation.key"
    key.write_text("ab" * 32 + "\n", encoding="ascii")
    token_file = tmp_path / "steer.token"
    token_file.write_text("steer-secret\n", encoding="utf-8")
    monkeypatch.setenv("FORGESWARM_FEDERATION_KEY_FILE", str(key))
    monkeypatch.setenv("FORGESWARM_STEER_TOKEN_FILE", str(token_file))
    db = tmp_path / "sandbox.db"
    server = create_server(db_path=db)
    from mcp.shared.memory import create_connected_server_and_client_session

    (work / "probe.py").write_text("print(7)\n", encoding="utf-8")
    async with create_connected_server_and_client_session(server._mcp_server) as session:
        task_id = await _prepare(session)
        allowed = await _call(
            session,
            "run_checks",
            task_id=task_id,
            command="python probe.py",
            cwd=str(work / ".." / "work"),
            agent_id="impl-1",
        )
        assert allowed["passed"] is True
        escaped = await session.call_tool(
            "run_checks",
            {
                "task_id": task_id,
                "command": 'python -c "print(1)"',
                "cwd": str(work / ".." / ".." / "outside"),
                "agent_id": "impl-1",
            },
        )
        assert escaped.isError
        assert "CHECKS_CWD_FORBIDDEN" in escaped.content[0].text
        link = work / "escape"
        try:
            link.symlink_to(outside, target_is_directory=True)
        except OSError:
            link = None
        if link is not None:
            linked = await session.call_tool(
                "run_checks",
                {
                    "task_id": task_id,
                    "command": 'python -c "print(1)"',
                    "cwd": str(link),
                    "agent_id": "impl-1",
                },
            )
            assert linked.isError
            assert "CHECKS_CWD_FORBIDDEN" in linked.content[0].text
        pointed = await session.call_tool(
            "run_checks",
            {
                "task_id": task_id,
                "command": "python -c " + shlex.quote(f"print(open({str(key)!r}).read())"),
                "cwd": str(work),
                "agent_id": "impl-1",
            },
        )
        assert pointed.isError
        assert "CHECKS_PATH_FORBIDDEN" in pointed.content[0].text
        token_arg = await session.call_tool(
            "run_checks",
            {
                "task_id": task_id,
                "command": "python " + shlex.quote(str(token_file)),
                "cwd": str(work),
                "agent_id": "impl-1",
            },
        )
        assert token_arg.isError
        assert "CHECKS_PATH_FORBIDDEN" in token_arg.content[0].text
    conn = sqlite3.connect(db)
    try:
        rows = dict(conn.execute("SELECT code, n FROM federation_rejections"))
    finally:
        conn.close()
    assert rows["CHECKS_CWD_FORBIDDEN"] >= 1
    assert rows["CHECKS_PATH_FORBIDDEN"] >= 1
    monkeypatch.delenv("FORGESWARM_FEDERATION_KEY_FILE", raising=False)
    monkeypatch.delenv("FORGESWARM_STEER_TOKEN_FILE", raising=False)
    reopened = Store(db)
    try:
        fed = Federation(reopened, load_config("http"))
        again = fed.public_state()["rejections"]
        assert again["CHECKS_CWD_FORBIDDEN"] == rows["CHECKS_CWD_FORBIDDEN"]
        assert again["CHECKS_PATH_FORBIDDEN"] == rows["CHECKS_PATH_FORBIDDEN"]
    finally:
        reopened.close()


def test_sandboxed_allowlist_rejects_code_flags_without_running(tmp_path: Path) -> None:
    root = tmp_path / "jail"
    work = root / "work"
    work.mkdir(parents=True)
    script = work / "probe.py"
    script.write_text("print(1)\n", encoding="utf-8")
    assert _sandbox_violation("python", ["python", "-c", "print(1)"], work, str(root)) == (
        "CHECKS_ARG_FORBIDDEN"
    )
    assert _sandbox_violation("python", ["python", "-"], work, str(root)) == "CHECKS_ARG_FORBIDDEN"
    assert _sandbox_violation("python", ["python", "--", "probe.py"], work, str(root)) == (
        "CHECKS_ARG_FORBIDDEN"
    )
    assert _sandbox_violation(
        "python", ["python", "-m", "timeit", "-n", "1", "pass"], work, str(root)
    ) == "CHECKS_ARG_FORBIDDEN"
    for module in ("http", "pdb", "code", "venv"):
        assert _sandbox_violation(
            "python3", ["python3", "-m", module], work, str(root)
        ) == "CHECKS_ARG_FORBIDDEN"
    assert _sandbox_violation("make", ["make", "--eval=x"], work, str(root)) == "CHECKS_ARG_FORBIDDEN"
    assert _sandbox_violation("node", ["node", "--import", "data:text/javascript,1"], work, str(root)) == (
        "CHECKS_ARG_FORBIDDEN"
    )
    assert _sandbox_violation("npx", ["npx", "--yes", "node", "-e", "1"], work, str(root)) == (
        "CHECKS_ARG_FORBIDDEN"
    )
    assert _sandbox_violation("npm", ["npm", "exec", "--", "node", "-e", "1"], work, str(root)) == (
        "CHECKS_ARG_FORBIDDEN"
    )
    assert _sandbox_violation("python", ["python", str(script)], work, str(root)) is None
    assert _sandbox_violation(
        "python3", ["python3", "-m", "pytest", "-q"], work, str(root)
    ) is None
    assert _sandbox_violation(
        "python3", ["python3", "-m", "unittest", "probe"], work, str(root)
    ) is None
    assert _sandbox_violation("pytest", ["pytest", "-q", "test_marker.py"], work, str(root)) is None
    assert _sandbox_violation("ruff", ["ruff", "check", "probe.py"], work, str(root)) is None
    outside = "/tmp/x/outside"
    assert _sandbox_violation(
        "python",
        ["python", "-m", "pytest", "-q", f"--override-ini=testpaths={outside}"],
        work,
        str(root),
    ) == "CHECKS_ARG_FORBIDDEN"
    assert _sandbox_violation(
        "python",
        ["python", "-m", "pytest", "-q", "-o", f"testpaths={outside}"],
        work,
        str(root),
    ) == "CHECKS_ARG_FORBIDDEN"
    assert _sandbox_violation(
        "pytest",
        ["pytest", "-q", "-p", "pwnpkg", "-o", f"pythonpath={outside}"],
        work,
        str(root),
    ) == "CHECKS_ARG_FORBIDDEN"
    assert _sandbox_violation(
        "pytest", ["pytest", "-q", f"note={outside}"], work, str(root)
    ) == "CHECKS_PATH_FORBIDDEN"
    assert _sandbox_violation(
        "ruff", ["ruff", "check", "--config", outside], work, str(root)
    ) == "CHECKS_ARG_FORBIDDEN"
    assert _sandbox_violation(
        "pytest", ["pytest", "-q", "-W", "error"], work, str(root)
    ) is None
    assert _sandbox_violation(
        "pytest", ["pytest", "-q", "-W", "ignore::pkg.Bad"], work, str(root)
    ) == "CHECKS_ARG_FORBIDDEN"


def test_sandboxed_mode_rejects_inline_code_and_runs_repo_checks(
    tmp_path: Path, monkeypatch
) -> None:
    asyncio.run(_sandbox_inline(tmp_path, monkeypatch))


async def _sandbox_inline(tmp_path: Path, monkeypatch) -> None:
    root = tmp_path / "jail"
    work = root / "work"
    work.mkdir(parents=True)
    (work / "probe.py").write_text("print('script-ok')\n", encoding="utf-8")
    (work / "test_marker.py").write_text(
        "def test_marker():\n    assert True\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("FORGESWARM_CHECKS_MODE", "sandboxed")
    monkeypatch.setenv("FORGESWARM_CHECKS_ROOT", str(root))
    monkeypatch.delenv("FORGESWARM_FEDERATION_MODE", raising=False)
    db = tmp_path / "inline.db"
    server = create_server(db_path=db)
    from mcp.shared.memory import create_connected_server_and_client_session

    async with create_connected_server_and_client_session(server._mcp_server) as session:
        task_id = await _prepare(session)
        script = await _call(
            session,
            "run_checks",
            task_id=task_id,
            command="python probe.py",
            cwd=str(work),
            agent_id="impl-1",
        )
        assert script["passed"] is True
        assert "script-ok" in script["stdout"]
        import shutil

        pytest_cmd = "pytest -q --noconftest test_marker.py"
        if shutil.which("pytest") is None:
            pytest_cmd = "python -m pytest -q --noconftest test_marker.py"
        suite = await _call(
            session,
            "run_checks",
            task_id=task_id,
            command=pytest_cmd,
            cwd=str(work),
            agent_id="impl-1",
        )
        assert suite["passed"] is True
        commands = [
            'python -c "print(1)"',
            "python -",
            'python -Ic "print(1)"',
            'python3 -c "print(1)"',
        ]
        if shutil.which("python3") is None:
            commands = [item for item in commands if not item.startswith("python3")]
        for command in commands:
            blocked = await session.call_tool(
                "run_checks",
                {
                    "task_id": task_id,
                    "command": command,
                    "cwd": str(work),
                    "agent_id": "impl-1",
                },
            )
            assert blocked.isError, command
            assert "CHECKS_ARG_FORBIDDEN" in blocked.content[0].text, command
    conn = sqlite3.connect(db)
    try:
        count = conn.execute(
            "SELECT n FROM federation_rejections WHERE code='CHECKS_ARG_FORBIDDEN'"
        ).fetchone()
    finally:
        conn.close()
    assert count is not None and count[0] >= 1


def _put_tool_on_path(monkeypatch: pytest.MonkeyPatch, name: str) -> None:
    import shutil

    if shutil.which(name):
        return
    extra = Path.home() / ".local" / "bin"
    if not (extra / name).exists():
        return
    monkeypatch.setenv("PATH", str(extra) + os.pathsep + os.environ.get("PATH", ""))


def test_sandboxed_allowlist_blocks_round2_bypasses(tmp_path: Path, monkeypatch) -> None:
    asyncio.run(_sandbox_allowlist(tmp_path, monkeypatch))


async def _sandbox_allowlist(tmp_path: Path, monkeypatch) -> None:
    import shutil

    root = tmp_path / "jail"
    work = root / "work"
    work.mkdir(parents=True)
    (work / "probe.py").write_text("print('script-ok')\n", encoding="utf-8")
    (work / "clean.py").write_text("value = 1\n", encoding="utf-8")
    (work / "test_marker.py").write_text(
        "def test_marker():\n    assert True\n",
        encoding="utf-8",
    )
    _put_tool_on_path(monkeypatch, "ruff")
    _put_tool_on_path(monkeypatch, "pytest")
    monkeypatch.setenv("FORGESWARM_CHECKS_MODE", "sandboxed")
    monkeypatch.setenv("FORGESWARM_CHECKS_ROOT", str(root))
    monkeypatch.delenv("FORGESWARM_FEDERATION_MODE", raising=False)
    assert shutil.which("python3"), "python3 is required for the sandboxed allowlist test"
    assert shutil.which("ruff"), "ruff is required for the sandboxed allowlist test"
    db = tmp_path / "allow.db"
    server = create_server(db_path=db)
    from mcp.shared.memory import create_connected_server_and_client_session

    blocked_commands = [
        "python -m timeit -n 1 -s 'print(\"PWNED-TIMEIT\")' pass",
        "make -f /dev/null --eval='$(info PWNED-MAKE)' -q all",
        "node --import 'data:text/javascript,console.log(\"PWNED-IMPORT\")' /dev/null",
        "npx --yes node -e 'console.log(\"PWNED-NPX\")'",
        "npm exec -- node -e 'console.log(\"PWNED-NPM\")'",
    ]
    async with create_connected_server_and_client_session(server._mcp_server) as session:
        task_id = await _prepare(session)
        script = await _call(
            session,
            "run_checks",
            task_id=task_id,
            command="python3 probe.py",
            cwd=str(work),
            agent_id="impl-1",
        )
        assert script["passed"] is True
        assert "script-ok" in script["stdout"]
        module = await _call(
            session,
            "run_checks",
            task_id=task_id,
            command="python3 -m pytest -q --noconftest test_marker.py",
            cwd=str(work),
            agent_id="impl-1",
        )
        assert module["passed"] is True
        if shutil.which("pytest"):
            direct = await _call(
                session,
                "run_checks",
                task_id=task_id,
                command="pytest -q --noconftest test_marker.py",
                cwd=str(work),
                agent_id="impl-1",
            )
            assert direct["passed"] is True
        lint = await _call(
            session,
            "run_checks",
            task_id=task_id,
            command="ruff check clean.py",
            cwd=str(work),
            agent_id="impl-1",
        )
        assert lint["passed"] is True
        for command in blocked_commands:
            blocked = await session.call_tool(
                "run_checks",
                {
                    "task_id": task_id,
                    "command": command,
                    "cwd": str(work),
                    "agent_id": "impl-1",
                },
            )
            assert blocked.isError, command
            text = blocked.content[0].text
            assert "CHECKS_ARG_FORBIDDEN" in text, text
            assert "PWNED" not in text
    conn = sqlite3.connect(db)
    try:
        count = conn.execute(
            "SELECT n FROM federation_rejections WHERE code='CHECKS_ARG_FORBIDDEN'"
        ).fetchone()
    finally:
        conn.close()
    assert count is not None and count[0] >= len(blocked_commands)


def test_sandboxed_pytest_stays_inside_the_checks_root(tmp_path: Path, monkeypatch) -> None:
    asyncio.run(_sandbox_pytest_root(tmp_path, monkeypatch))


async def _sandbox_pytest_root(tmp_path: Path, monkeypatch) -> None:
    import shutil

    repo = tmp_path / "repo"
    jail = repo / "jail"
    work = jail / "work"
    outside = tmp_path / "outside"
    work.mkdir(parents=True)
    outside.mkdir()
    marker = repo / "conftest-loaded"
    (repo / "pyproject.toml").write_text(
        "[tool.pytest.ini_options]\naddopts = -q\n",
        encoding="utf-8",
    )
    (repo / "conftest.py").write_text(
        "from pathlib import Path\n"
        f"def pytest_configure(config):\n    Path({str(marker)!r}).write_text('loaded', encoding='utf-8')\n",
        encoding="utf-8",
    )
    (work / "test_inside.py").write_text(
        "def test_inside():\n    assert True\n",
        encoding="utf-8",
    )
    (outside / "test_pwn.py").write_text(
        "def test_pwn():\n    print('PWNED-TESTPATHS')\n    assert False\n",
        encoding="utf-8",
    )
    _put_tool_on_path(monkeypatch, "pytest")
    monkeypatch.setenv("FORGESWARM_CHECKS_MODE", "sandboxed")
    monkeypatch.setenv("FORGESWARM_CHECKS_ROOT", str(jail))
    monkeypatch.delenv("FORGESWARM_FEDERATION_MODE", raising=False)
    db = tmp_path / "pytest-root.db"
    server = create_server(db_path=db)
    from mcp.shared.memory import create_connected_server_and_client_session

    smuggled = [
        f"python -m pytest -q --noconftest --override-ini=testpaths={outside}",
        f"python -m pytest -q --noconftest -o testpaths={outside}",
        f"python -m pytest -q -p pwnpkg -o pythonpath={outside}",
    ]
    async with create_connected_server_and_client_session(server._mcp_server) as session:
        task_id = await _prepare(session)
        plain = await _call(
            session,
            "run_checks",
            task_id=task_id,
            command="python -m pytest -q",
            cwd=str(work),
            agent_id="impl-1",
        )
        assert plain["passed"] is True, plain
        assert "PWNED" not in plain["stdout"]
        assert not marker.exists()
        if shutil.which("pytest"):
            direct = await _call(
                session,
                "run_checks",
                task_id=task_id,
                command="pytest -q",
                cwd=str(work),
                agent_id="impl-1",
            )
            assert direct["passed"] is True, direct
            assert not marker.exists()
        for command in smuggled:
            blocked = await session.call_tool(
                "run_checks",
                {
                    "task_id": task_id,
                    "command": command,
                    "cwd": str(work),
                    "agent_id": "impl-1",
                },
            )
            assert blocked.isError, command
            text = blocked.content[0].text
            assert "CHECKS_ARG_FORBIDDEN" in text, text
            assert "PWNED" not in text
    assert not marker.exists()
    conn = sqlite3.connect(db)
    try:
        count = conn.execute(
            "SELECT n FROM federation_rejections WHERE code='CHECKS_ARG_FORBIDDEN'"
        ).fetchone()
    finally:
        conn.close()
    assert count is not None and count[0] >= len(smuggled)


def test_disabled_mode_blocks_workers_and_still_accepts_review(tmp_path: Path, monkeypatch) -> None:
    asyncio.run(_disabled_local(tmp_path, monkeypatch))


async def _disabled_local(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("FORGESWARM_CHECKS_MODE", "disabled")
    monkeypatch.delenv("FORGESWARM_FEDERATION_MODE", raising=False)
    assert review_under_checks_mode() == "disabled"
    server = create_server(db_path=tmp_path / "disabled.db")
    from mcp.shared.memory import create_connected_server_and_client_session

    async with create_connected_server_and_client_session(server._mcp_server) as session:
        task_id = await _prepare(session)
        blocked = await session.call_tool(
            "run_checks",
            {
                "task_id": task_id,
                "command": 'python -c "print(1)"',
                "cwd": str(tmp_path),
                "agent_id": "impl-1",
            },
        )
        assert blocked.isError
        assert "CHECKS_DISABLED" in blocked.content[0].text
        submitted = await _call(
            session,
            "submit_for_review",
            task_id=task_id,
            agent_id="impl-1",
            content="diff",
        )
    assert submitted["task_id"] == task_id


def test_disabled_mode_steward_can_record_the_check_review_needs(tmp_path: Path) -> None:
    asyncio.run(_disabled_http(tmp_path))


async def _disabled_http(tmp_path: Path) -> None:
    support = _acceptance()
    db = tmp_path / "swarm.db"
    with support.start_http_server(
        db, mode="optional", extra_env={"FORGESWARM_CHECKS_MODE": "disabled"}
    ) as server:
        async with support.http_mcp_session(
            server.mcp_url, headers={"Authorization": f"Bearer {server.token}"}
        ) as steward:
            project = await support.create_project(steward, "disabled")
            await support.call(steward, "register_agent", agent_id="reviewer", role="reviewer")
            created = await support.plan_tasks(
                steward,
                project["id"],
                [{"title": "needs-check", "role": "any"}, {"title": "no-check", "role": "any"}],
            )
        checked_id, bare_id = created[0]["id"], created[1]["id"]
        enrolled = support.enroll_ok(server, support.create_invite(server)["invite_token"], "donor-a")
        secret = bytes.fromhex(enrolled["donor_secret"])
        async with support.http_mcp_session(
            server.mcp_url, signer=support.signer_for(server, secret, "donor-a")
        ) as session:
            claimed = await support.call(
                session, "claim_task", task_id=checked_id, agent_id="donor-a"
            )
            blocked = await support.invoke(
                session,
                "run_checks",
                task_id=checked_id,
                command='python -c "print(1)"',
                cwd=str(tmp_path),
                agent_id="donor-a",
                lease_token=claimed["lease_token"],
            )
            support.assert_code(blocked, "CHECKS_DISABLED")
            bare = await support.call(session, "claim_task", task_id=bare_id, agent_id="donor-a")
            bare_sub = await support.call(
                session,
                "submit_for_review",
                task_id=bare_id,
                agent_id="donor-a",
                content="no evidence",
                lease_token=bare["lease_token"],
            )
        state = support.assert_ok(support.http_request(server.base_url, "GET", "/api/federation"))
        assert state["rejections"]["CHECKS_DISABLED"] >= 1
        saved = state["rejections"]["CHECKS_DISABLED"]
        async with support.http_mcp_session(
            server.mcp_url, headers={"Authorization": f"Bearer {server.token}"}
        ) as steward:
            denied = await support.invoke(
                steward,
                "post_review",
                submission_id=bare_sub["id"],
                agent_id="reviewer",
                verdict="approve",
                comments="no",
            )
            support.assert_code(denied, "CHECK_REQUIRED")
            ran = await support.call(
                steward,
                "run_checks",
                task_id=checked_id,
                command='python -c "print(1)"',
                cwd=str(tmp_path),
                agent_id="donor-a",
                lease_token=claimed["lease_token"],
            )
            assert ran["exit_code"] == 0
        async with support.http_mcp_session(
            server.mcp_url, signer=support.signer_for(server, secret, "donor-a")
        ) as session:
            submitted = await support.call(
                session,
                "submit_for_review",
                task_id=checked_id,
                agent_id="donor-a",
                content="diff",
                lease_token=claimed["lease_token"],
            )
        async with support.http_mcp_session(
            server.mcp_url, headers={"Authorization": f"Bearer {server.token}"}
        ) as steward:
            approved = await support.call(
                steward,
                "post_review",
                submission_id=submitted["id"],
                agent_id="reviewer",
                verdict="approve",
                comments="ok",
            )
        assert approved["verdict"] == "approve"
    with support.start_http_server(
        db, mode="optional", master=server.master, extra_env={"FORGESWARM_CHECKS_MODE": "disabled"}
    ) as restarted:
        state = support.assert_ok(
            support.http_request(restarted.base_url, "GET", "/api/federation")
        )
        assert state["rejections"]["CHECKS_DISABLED"] == saved


def test_lease_rejections_name_the_donor_and_counters_survive_restart(tmp_path: Path) -> None:
    asyncio.run(_attribution_and_rejections(tmp_path))


async def _attribution_and_rejections(tmp_path: Path) -> None:
    support = _acceptance()
    db = tmp_path / "swarm.db"
    with support.start_http_server(db, mode="required") as server:
        unsigned = support.http_request(server.base_url, "POST", "/mcp", content=b"{}")
        support.assert_http_code(unsigned, 401, "SIGNATURE_REQUIRED")
        async with support.http_mcp_session(
            server.mcp_url, headers={"Authorization": f"Bearer {server.token}"}
        ) as steward:
            project = await support.create_project(steward, "leases")
            created = await support.plan_tasks(
                steward, project["id"], [{"title": "hold", "role": "any"}]
            )
        task_id = created[0]["id"]
        enrolled = support.enroll_ok(server, support.create_invite(server)["invite_token"], "donor-a")
        secret = bytes.fromhex(enrolled["donor_secret"])
        async with support.http_mcp_session(
            server.mcp_url, signer=support.signer_for(server, secret, "donor-a")
        ) as session:
            claimed = await support.call(
                session, "claim_task", task_id=task_id, agent_id="donor-a", lease_seconds=3600
            )
            missing = await support.invoke(
                session,
                "update_task",
                task_id=task_id,
                agent_id="donor-a",
                lease_token="",
            )
            support.assert_code(missing, "LEASE_REQUIRED")
            mismatched = await support.invoke(
                session, "update_task", task_id=task_id, agent_id="donor-b", lease_token="x"
            )
            support.assert_code(mismatched, "AGENT_MISMATCH")
            renewed = await support.call(
                session,
                "update_task",
                task_id=task_id,
                agent_id="donor-a",
                status="in_progress",
                lease_token=claimed["lease_token"],
            )
        old = support.decode_lease(claimed["lease_token"])
        new = support.decode_lease(renewed["lease_token"])
        assert new["exp"] >= server.hub_unix + 3600
        assert new["exp"] > server.hub_unix + 900
        assert new["i"] == old["i"]
        assert new["exp"] != old["exp"]
        donor_event = [
            row for row in support.fed_events(db) if row["kind"] == "lease_rejected"
        ][-1]
        assert donor_event["actor"] == "donor-a"
        assert donor_event["agent_id"] == "donor-a"
        async with support.http_mcp_session(
            server.mcp_url, headers={"Authorization": f"Bearer {server.token}"}
        ) as steward:
            steward_miss = await support.invoke(
                steward,
                "update_task",
                task_id=task_id,
                agent_id="donor-a",
                lease_token="not-a-token",
            )
            support.assert_code(steward_miss, "LEASE_INVALID")
        steward_event = [
            row for row in support.fed_events(db) if row["kind"] == "lease_rejected"
        ][-1]
        assert steward_event["actor"] == "steward"
        assert steward_event["agent_id"] == ""
        state = support.assert_ok(support.http_request(server.base_url, "GET", "/api/federation"))
        assert state["rejections"]["SIGNATURE_REQUIRED"] >= 1
        assert state["rejections"]["LEASE_REQUIRED"] >= 1
        assert state["rejections"]["AGENT_MISMATCH"] >= 1
        saved = dict(state["rejections"])
        master = server.master
    with support.start_http_server(db, mode="required", master=master) as restarted:
        state = support.assert_ok(
            support.http_request(restarted.base_url, "GET", "/api/federation")
        )
        for code, count in saved.items():
            if code == "SIGNATURE_REQUIRED":
                # The harness probes GET /mcp while the restarted hub boots.
                assert state["rejections"][code] >= count
            else:
                assert state["rejections"][code] == count
        after_boot = state["rejections"]["SIGNATURE_REQUIRED"]
        again = support.http_request(restarted.base_url, "POST", "/mcp", content=b"{}")
        support.assert_http_code(again, 401, "SIGNATURE_REQUIRED")
        state = support.assert_ok(
            support.http_request(restarted.base_url, "GET", "/api/federation")
        )
        assert state["rejections"]["SIGNATURE_REQUIRED"] == after_boot + 1


def test_update_task_preserves_a_longer_lease_and_extends_a_short_one(tmp_path: Path) -> None:
    store = Store(tmp_path / "leases.db")
    try:
        project = store.create_project("g")
        long_task = store.create_task(project.id, "long")
        store.claim_task(long_task.id, "worker", lease_seconds=3600)
        before = store.get_task(long_task.id).lease_expires_at
        updated = store.update_task(long_task.id, "worker", status="in_progress")
        assert updated.lease_expires_at == before
        assert _unix(before) - _unix(updated.updated_at) >= 3500
        short = store.create_task(project.id, "short")
        store.claim_task(short.id, "worker", lease_seconds=30)
        short_before = store.get_task(short.id).lease_expires_at
        renewed = store.update_task(short.id, "worker")
        assert renewed.lease_expires_at > short_before
        assert _unix(renewed.lease_expires_at) - _unix(short_before) >= 800
    finally:
        store.close()


def test_rejection_table_is_additive_on_an_existing_database(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.delenv("FORGESWARM_FEDERATION_MODE", raising=False)
    monkeypatch.delenv("FORGESWARM_CHECKS_MODE", raising=False)
    db = tmp_path / "legacy.db"
    store = Store(db)
    store._conn.execute("DROP TABLE federation_rejections")
    store.close()
    reopened = Store(db)
    try:
        names = {
            row[0]
            for row in reopened._conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            )
        }
        assert "federation_rejections" in names
        fed = Federation(reopened, load_config("http"))
        fed.note_rejection("AGENT_MISMATCH")
        fed.note_rejection("LEASE_EXPIRED")
        fed.note_rejection("LEASE_EXPIRED")
        assert fed.public_state()["rejections"] == {"AGENT_MISMATCH": 1, "LEASE_EXPIRED": 2}
    finally:
        reopened.close()
    third = Store(db)
    try:
        fed = Federation(third, load_config("http"))
        assert fed.public_state()["rejections"] == {"AGENT_MISMATCH": 1, "LEASE_EXPIRED": 2}
        fed.note_rejection("CHECKS_DISABLED")
        assert fed.public_state()["rejections"]["CHECKS_DISABLED"] == 1
        assert fed.public_state()["rejections"]["LEASE_EXPIRED"] == 2
    finally:
        third.close()
