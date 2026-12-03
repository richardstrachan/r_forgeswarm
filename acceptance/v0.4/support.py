"""Shared helpers for the v0.4 acceptance suite.

HTTP cases start the real ``forgeswarm --transport http`` entrypoint. The
domain clock is frozen when ``FORGESWARM_TEST_MODE=1``, which is the default.
"""

from __future__ import annotations

import json
import os
import re
import sqlite3
import subprocess
import sys
import time
from contextlib import asynccontextmanager, contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterator

import httpx
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client

from contract import V04_CODES

_PORT = re.compile(r"http://127\.0\.0\.1:(\d+)")
LOG_NAME = "forgeswarm-http.log"
PASS_CMD = 'python -c "import time; time.sleep(0.05)"'
FAIL_CMD = 'python -c "import sys; sys.exit(1)"'


def tool_text(result: Any) -> str:
    chunks: list[str] = []
    for block in result.content or []:
        text = getattr(block, "text", "")
        if text:
            chunks.append(text)
    return "\n".join(chunks)


def tool_payload(result: Any) -> Any:
    structured = result.structuredContent
    if isinstance(structured, dict) and structured:
        if set(structured.keys()) == {"result"}:
            return structured["result"]
        return structured
    text = tool_text(result).strip()
    if not text:
        return None
    return json.loads(text)


def result_code(result: Any) -> str | None:
    structured = result.structuredContent
    if isinstance(structured, dict):
        code = structured.get("code")
        if isinstance(code, str):
            return code
        inner = structured.get("result")
        if isinstance(inner, dict) and isinstance(inner.get("code"), str):
            return inner["code"]
    text = tool_text(result)
    for code in V04_CODES:
        if code in text:
            return code
    return None


def assert_code(result: Any, code: str) -> None:
    found = result_code(result)
    text = tool_text(result)
    structured = result.structuredContent if isinstance(result.structuredContent, dict) else {}
    matched = found == code or (result.isError and code in text) or structured.get("code") == code
    assert matched, f"expected {code}, isError={result.isError}, body={text[:800]!r}"


def assert_text(result: Any, snippet: str) -> None:
    text = tool_text(result)
    assert snippet in text, text[:800]


async def invoke(session: ClientSession, tool: str, **kwargs: Any) -> Any:
    try:
        return await session.call_tool(tool, kwargs)
    except Exception as exc:
        raise AssertionError(f"{tool} transport error: {type(exc).__name__}: {exc}") from exc


async def call(session: ClientSession, tool: str, **kwargs: Any) -> Any:
    result = await invoke(session, tool, **kwargs)
    assert not result.isError, f"{tool} failed: {tool_text(result)[:800]}"
    return tool_payload(result)


@asynccontextmanager
async def http_mcp_session(mcp_url: str):
    async with streamable_http_client(mcp_url) as (read, write, _session_id):
        async with ClientSession(read, write) as session:
            await session.initialize()
            yield session


@dataclass
class RunningServer:
    base_url: str
    mcp_url: str
    db_path: Path
    token: str
    log_path: Path
    test_mode: bool

    def log_text(self) -> str:
        if not self.log_path.exists():
            return ""
        return self.log_path.read_text(encoding="utf-8", errors="replace")


@contextmanager
def start_http_server(
    db_path: Path,
    token: str = "steer-token-v04",
    *,
    test_mode: bool = True,
) -> Iterator[RunningServer]:
    """Start ``python -m forgeswarm --transport http`` bound to port 0."""
    log_path = db_path.parent / LOG_NAME
    log_handle = log_path.open("w", encoding="utf-8")
    env = os.environ.copy()
    env["PYTHONUNBUFFERED"] = "1"
    env["FORGESWARM_STEER_TOKEN"] = token
    if test_mode:
        env["FORGESWARM_TEST_MODE"] = "1"
    else:
        env.pop("FORGESWARM_TEST_MODE", None)
    proc = subprocess.Popen(
        [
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
            str(db_path),
        ],
        stdout=log_handle,
        stderr=subprocess.STDOUT,
        env=env,
    )
    try:
        deadline = time.time() + 15
        port = ""
        while time.time() < deadline:
            if proc.poll() is not None:
                log_handle.flush()
                raise RuntimeError(
                    f"forgeswarm exited {proc.returncode}: "
                    f"{log_path.read_text(errors='replace')[-2000:]}"
                )
            match = _PORT.search(log_path.read_text(encoding="utf-8", errors="replace"))
            if match:
                port = match.group(1)
                break
            time.sleep(0.05)
        else:
            raise RuntimeError(
                f"server did not listen: {log_path.read_text(errors='replace')[-2000:]}"
            )
        base_url = f"http://127.0.0.1:{port}"
        running = RunningServer(base_url, f"{base_url}/mcp", db_path, token, log_path, test_mode)
        ready = time.time() + 5
        last_error = ""
        while time.time() < ready:
            try:
                httpx.get(running.mcp_url, timeout=0.5)
                break
            except httpx.HTTPError as exc:
                last_error = str(exc)
                time.sleep(0.05)
        else:
            raise RuntimeError(f"mcp endpoint did not answer ({last_error})")
        yield running
    finally:
        log_handle.close()
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)


def http_request(
    base_url: str,
    method: str,
    path: str,
    *,
    token: str | None = None,
    authorization: str | None = None,
    json_body: dict | None = None,
    origin: str | None = None,
    params: dict | None = None,
) -> httpx.Response:
    headers: dict[str, str] = {}
    if authorization is not None:
        headers["Authorization"] = authorization
    elif token is not None:
        headers["Authorization"] = f"Bearer {token}"
    if origin is not None:
        headers["Origin"] = origin
    return httpx.request(
        method,
        f"{base_url}{path}",
        json=json_body,
        headers=headers,
        params=params,
        timeout=30,
    )


def steer_post(
    base_url: str,
    path: str,
    body: dict,
    token: str | None,
    *,
    origin: str | None = None,
) -> httpx.Response:
    return http_request(base_url, "POST", path, token=token, json_body=body, origin=origin)


def assert_steer_ok(response: httpx.Response) -> dict:
    assert response.status_code == 200, response.text[:500]
    body = response.json()
    assert body.get("ok") is True, body
    return body


def assert_http_code(response: httpx.Response, status: int, code: str) -> dict:
    assert response.status_code == status, response.text[:500]
    body = response.json()
    assert body.get("ok") is False, body
    assert body.get("code") == code, body
    return body


def advance(server: RunningServer, seconds: int) -> dict:
    return assert_steer_ok(
        steer_post(server.base_url, "/steer/_test/advance", {"seconds": seconds}, server.token)
    )


def set_tier(server: RunningServer, agent_id: str, tier: str, **extra: Any) -> dict:
    body: dict[str, Any] = {"agent_id": agent_id, "tier": tier}
    body.update(extra)
    return assert_steer_ok(
        steer_post(server.base_url, "/steer/donor-tier", body, server.token)
    )


def fetchall(db_path: Path, sql: str, args: tuple = ()) -> list[dict]:
    conn = sqlite3.connect(db_path, timeout=5)
    conn.row_factory = sqlite3.Row
    try:
        return [dict(row) for row in conn.execute(sql, args).fetchall()]
    except sqlite3.OperationalError as exc:
        raise AssertionError(f"sqlite: {exc}") from exc
    finally:
        conn.close()


def role_events(db_path: Path, agent_id: str, role: str | None = None) -> list[dict]:
    if role is None:
        return fetchall(
            db_path,
            "SELECT * FROM role_events WHERE agent_id=? ORDER BY id",
            (agent_id,),
        )
    return fetchall(
        db_path,
        "SELECT * FROM role_events WHERE agent_id=? AND role=? ORDER BY id",
        (agent_id, role),
    )


async def register_donor(session: ClientSession, agent_id: str, **kwargs: Any) -> dict:
    return await call(session, "register_donor", agent_id=agent_id, **kwargs)


async def create_project(session: ClientSession, goal: str) -> dict:
    return await call(session, "create_project", goal=goal, constraints="")


async def plan_tasks(session: ClientSession, project_id: int, tasks: list[dict]) -> list[dict]:
    created = await call(session, "submit_plan", project_id=project_id, tasks=tasks)
    return created["created_tasks"]


async def run_check(
    session: ClientSession,
    task_id: int,
    cwd: str,
    *,
    passed: bool = True,
    agent_id: str = "",
) -> Any:
    return await call(
        session,
        "run_checks",
        task_id=task_id,
        command=PASS_CMD if passed else FAIL_CMD,
        cwd=cwd,
        agent_id=agent_id,
    )


async def claim(session: ClientSession, task_id: int, agent_id: str, lease: int = 3600) -> Any:
    return await call(
        session, "claim_task", task_id=task_id, agent_id=agent_id, lease_seconds=lease
    )


async def passing_checks(
    session: ClientSession,
    project_id: int,
    agent_id: str,
    count: int,
    cwd: str,
    *,
    role: str = "implementer",
) -> list[int]:
    tasks = [{"title": f"pass-{index}", "role": role, "priority": 1} for index in range(count)]
    created = await plan_tasks(session, project_id, tasks)
    ids = [row["id"] for row in created]
    for task_id in ids:
        await claim(session, task_id, agent_id)
        await run_check(session, task_id, cwd, passed=True, agent_id=agent_id)
    return ids


def repo_root() -> Path:
    return Path(__file__).resolve().parents[2]


def load_json(name: str) -> dict:
    path = Path(__file__).resolve().parent / name
    return json.loads(path.read_text(encoding="utf-8"))
