"""Shared helpers for the v0.3 acceptance suite.

HTTP cases start the real ``forgeswarm --transport http`` entrypoint on port
``0``. The domain clock is frozen when ``test_mode`` is set, which is the
default so rate and expiry tests do not sleep.
"""

from __future__ import annotations

import base64
import json
import os
import re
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

from contract import (
    AGENT_UNKNOWN,
    ALREADY_VOTED,
    ARTIFACT_BINARY,
    ARTIFACT_NAME,
    ARTIFACT_NOT_FOUND,
    ARTIFACT_SHA_MISMATCH,
    ARTIFACT_TOO_LARGE,
    CAPABILITY_MISSING,
    CSRF_ORIGIN,
    DUPLICATE,
    NOT_ELIGIBLE,
    PAUSED,
    PROJECT_QUOTA,
    PROPOSAL_CLOSED,
    QUOTA_EXCEEDED,
    RATE_LIMITED,
    REF_CONFLICT,
    REF_INVALID,
    ROLE_CONFUSION,
    TIER_INSUFFICIENT,
    UNAUTHORIZED,
)

_ERROR_CODES = (
    PAUSED,
    AGENT_UNKNOWN,
    TIER_INSUFFICIENT,
    CAPABILITY_MISSING,
    QUOTA_EXCEEDED,
    RATE_LIMITED,
    ARTIFACT_TOO_LARGE,
    ARTIFACT_NAME,
    ARTIFACT_BINARY,
    ARTIFACT_NOT_FOUND,
    ARTIFACT_SHA_MISMATCH,
    PROJECT_QUOTA,
    REF_INVALID,
    REF_CONFLICT,
    NOT_ELIGIBLE,
    ALREADY_VOTED,
    PROPOSAL_CLOSED,
    DUPLICATE,
    UNAUTHORIZED,
    ROLE_CONFUSION,
    CSRF_ORIGIN,
)

_PORT = re.compile(r"http://127\.0\.0\.1:(\d+)")
LOG_NAME = "forgeswarm-http.log"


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
    """A structured rejection: MCP isError and/or a payload carrying ``code``."""
    found = result_code(result)
    text = tool_text(result)
    structured = result.structuredContent if isinstance(result.structuredContent, dict) else {}
    matched = found == code or (result.isError and code in text) or structured.get("code") == code
    assert matched, f"expected {code}, isError={result.isError}, body={text[:600]!r}"


async def call(session: ClientSession, tool: str, **kwargs: Any) -> Any:
    result = await session.call_tool(tool, kwargs)
    assert not result.isError, f"{tool} failed: {tool_text(result)[:800]}"
    return tool_payload(result)


def b64_encode(payload: bytes) -> str:
    return base64.b64encode(payload).decode("ascii")


def b64_decode(payload: str) -> bytes:
    return base64.b64decode(payload.encode("ascii"), validate=True)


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
    token: str = "steer-token-v03",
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
    running: RunningServer | None = None
    try:
        deadline = time.time() + 15
        port = ""
        while time.time() < deadline:
            if proc.poll() is not None:
                log_handle.flush()
                raise RuntimeError(
                    f"forgeswarm exited {proc.returncode}: {log_path.read_text(errors='replace')[-2000:]}"
                )
            match = _PORT.search(log_path.read_text(encoding="utf-8", errors="replace"))
            if match:
                port = match.group(1)
                break
            time.sleep(0.05)
        else:
            raise RuntimeError(f"server did not listen: {log_path.read_text(errors='replace')[-2000:]}")
        base_url = f"http://127.0.0.1:{port}"
        running = RunningServer(
            base_url, f"{base_url}/mcp", db_path, token, log_path, test_mode
        )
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
    content: bytes | None = None,
    origin: str | None = None,
    cookie: str | None = None,
    params: dict | None = None,
) -> httpx.Response:
    headers: dict[str, str] = {}
    if authorization is not None:
        headers["Authorization"] = authorization
    elif token is not None:
        headers["Authorization"] = f"Bearer {token}"
    if origin is not None:
        headers["Origin"] = origin
    if cookie is not None:
        headers["Cookie"] = cookie
    return httpx.request(
        method,
        f"{base_url}{path}",
        json=json_body,
        content=content,
        headers=headers,
        params=params,
        timeout=10,
    )


def steer_post(
    base_url: str,
    path: str,
    body: dict,
    token: str | None,
    *,
    origin: str | None = None,
) -> httpx.Response:
    return http_request(
        base_url, "POST", path, token=token, json_body=body, origin=origin
    )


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


def load_steering_spec() -> dict:
    path = Path(__file__).resolve().parent / "steering_api.json"
    return json.loads(path.read_text(encoding="utf-8"))


def db_bytes(db_path: Path) -> bytes:
    blob = b""
    for suffix in ("", "-wal", "-shm"):
        path = Path(str(db_path) + suffix) if suffix else db_path
        if path.exists():
            blob += path.read_bytes()
    return blob
