"""Shared helpers for the v0.2 acceptance suite.

HTTP cases start the real `forgeswarm --transport http` entrypoint. In-process
cases use the same FastMCP server the v0.1 suite drives.
"""

from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import time
from contextlib import asynccontextmanager, contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterator

import httpx
import pytest
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client
from mcp.shared.memory import create_connected_server_and_client_session

from contract import (
    BRIEF_HEADER,
    BUDGET_EXCEEDED,
    CHECK_REQUIRED,
    DUPLICATE,
    EARLY_STOP,
    PAUSED,
    SECTION_CONTEXT,
    SECTION_DECISIONS,
    SECTION_FAILED,
)
from forgeswarm.server import create_server

_ERROR_CODES = (CHECK_REQUIRED, BUDGET_EXCEEDED, DUPLICATE, EARLY_STOP, PAUSED)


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
    for code in _ERROR_CODES:
        if code in text:
            return code
    return None


def assert_code(result: Any, code: str) -> None:
    """A structured v0.2 rejection: MCP isError and/or a payload carrying `code`."""
    found = result_code(result)
    text = tool_text(result)
    structured = result.structuredContent if isinstance(result.structuredContent, dict) else {}
    matched = found == code or (result.isError and code in text) or structured.get("code") == code
    assert matched, f"expected {code}, isError={result.isError}, body={text[:600]!r}"


def assert_duplicate(result: Any, existing_id: int) -> None:
    """Dedup returns the existing row id, or a DUPLICATE error that names it."""
    if not result.isError:
        body = tool_payload(result)
        assert isinstance(body, dict), body
        assert body.get("id") == existing_id, body
        return
    assert_code(result, DUPLICATE)
    structured = result.structuredContent if isinstance(result.structuredContent, dict) else {}
    named = structured.get("existing_id") == existing_id or str(existing_id) in tool_text(result)
    assert named, f"DUPLICATE must name existing id {existing_id}: {tool_text(result)[:600]}"


async def call(session: ClientSession, tool: str, **kwargs: Any) -> Any:
    result = await session.call_tool(tool, kwargs)
    assert not result.isError, f"{tool} failed: {tool_text(result)[:800]}"
    return tool_payload(result)


def contents_of(hits: Any) -> list[str]:
    if isinstance(hits, dict):
        hits = hits.get("result", hits.get("entries", []))
    found: list[str] = []
    for hit in hits or []:
        if isinstance(hit, dict):
            found.append(str(hit.get("content", "")))
        else:
            found.append(str(hit))
    return found


def task_by_id(tasks: Any, task_id: int) -> dict:
    rows = tasks
    if isinstance(tasks, dict):
        rows = tasks.get("result", tasks.get("tasks", []))
    for row in rows:
        if row.get("id") == task_id:
            return row
    pytest.fail(f"task {task_id} missing from {rows!r}"[:800])


def section_body(text: str, header: str, next_header: str | None) -> str:
    if header not in text:
        pytest.fail(f"brief missing {header!r}:\n{text[:1500]}")
    start = text.index(header) + len(header)
    if next_header is None:
        return text[start:]
    if next_header not in text[start:]:
        pytest.fail(f"brief missing {next_header!r} after {header!r}:\n{text[:1500]}")
    return text[start : text.index(next_header, start)]


def decisions_section(brief: str) -> str:
    return section_body(brief, SECTION_DECISIONS, SECTION_FAILED)


def failed_section(brief: str) -> str:
    return section_body(brief, SECTION_FAILED, SECTION_CONTEXT)


def context_section(brief: str) -> str:
    return section_body(brief, SECTION_CONTEXT, None)


def coerce_brief(payload: Any) -> str:
    if isinstance(payload, str):
        return payload
    if isinstance(payload, dict):
        for key in ("brief", "text", "content"):
            value = payload.get(key)
            if isinstance(value, str):
                return value
    pytest.fail(f"frontier brief must be text, got {payload!r}"[:600])


async def read_frontier_brief(session: ClientSession, project_id: int) -> str:
    """Tool and/or `swarm://project/{id}/frontier-brief`. Both must match if both exist."""
    tool = await session.call_tool("get_frontier_brief", {"project_id": project_id})
    tool_brief = None if tool.isError else coerce_brief(tool_payload(tool))
    resource_brief = None
    uri = f"swarm://project/{project_id}/frontier-brief"
    try:
        resource = await session.read_resource(uri)
    except Exception:
        resource = None
    if resource is not None and getattr(resource, "contents", None):
        body = resource.contents[0].text
        if isinstance(body, str) and body.startswith(BRIEF_HEADER):
            resource_brief = body
    if tool_brief and resource_brief and tool_brief != resource_brief:
        pytest.fail("get_frontier_brief and the frontier-brief resource are not byte-identical")
    brief = tool_brief or resource_brief
    if brief is None:
        pytest.fail(
            "v0.2 frontier brief is missing. Expected get_frontier_brief(project_id) "
            f"and/or {uri}. Tool said: {tool_text(tool)[:500]}"
        )
    if "\r" in brief:
        pytest.fail("frontier brief must use LF line endings")
    return brief


async def list_decision_rows(session: ClientSession, project_id: int) -> list[dict]:
    result = await session.call_tool("list_decisions", {"project_id": project_id})
    if result.isError:
        pytest.fail(f"list_decisions tool is required: {tool_text(result)[:500]}")
    payload = tool_payload(result)
    if isinstance(payload, dict) and isinstance(payload.get("decisions"), list):
        return payload["decisions"]
    if isinstance(payload, list):
        return payload
    pytest.fail(f"list_decisions must return a list, got {payload!r}"[:600])


@asynccontextmanager
async def memory_session(db_path: Path):
    server = create_server(db_path=db_path)
    async with create_connected_server_and_client_session(server._mcp_server) as session:
        yield session


@asynccontextmanager
async def http_mcp_session(mcp_url: str):
    async with streamable_http_client(mcp_url) as (read, write, _session_id):
        async with ClientSession(read, write) as session:
            await session.initialize()
            yield session


def free_port() -> int:
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


@dataclass
class RunningServer:
    base_url: str
    mcp_url: str
    db_path: Path
    token: str
    log_path: Path

    def log_text(self) -> str:
        if not self.log_path.exists():
            return ""
        return self.log_path.read_text(encoding="utf-8", errors="replace")[-4000:]


@contextmanager
def start_http_server(
    db_path: Path, token: str = "steer-token-v02"
) -> Iterator[RunningServer]:
    """Start `python -m forgeswarm --transport http` on an ephemeral port."""
    port = free_port()
    log_path = db_path.parent / "forgeswarm-http.log"
    log_handle = log_path.open("w", encoding="utf-8")
    env = os.environ.copy()
    env["FORGESWARM_STEER_TOKEN"] = token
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
            str(port),
            "--db",
            str(db_path),
        ],
        stdout=log_handle,
        stderr=subprocess.STDOUT,
        env=env,
    )
    base_url = f"http://127.0.0.1:{port}"
    mcp_url = f"{base_url}/mcp"
    running = RunningServer(base_url, mcp_url, db_path, token, log_path)
    try:
        deadline = time.time() + 15
        last_error = ""
        while time.time() < deadline:
            if proc.poll() is not None:
                raise RuntimeError(f"forgeswarm exited {proc.returncode}: {running.log_text()}")
            try:
                httpx.get(mcp_url, timeout=0.5)
                break
            except httpx.HTTPError as exc:
                last_error = str(exc)
                time.sleep(0.05)
        else:
            raise RuntimeError(f"server did not listen ({last_error}): {running.log_text()}")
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


def steer_post(base_url: str, path: str, body: dict, token: str | None) -> httpx.Response:
    headers = {}
    if token is not None:
        headers["Authorization"] = f"Bearer {token}"
    return httpx.post(f"{base_url}{path}", json=body, headers=headers, timeout=10)


def load_steering_spec() -> dict:
    path = Path(__file__).resolve().parent / "steering_api.json"
    return json.loads(path.read_text(encoding="utf-8"))


def assert_steer_ok(response: httpx.Response) -> dict:
    assert response.status_code == 200, response.text[:500]
    body = response.json()
    assert body.get("ok") is True, body
    return body
