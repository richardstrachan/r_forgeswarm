"""Shared helpers for the v0.5 acceptance suite.

HTTP cases start the real ``forgeswarm --transport http`` entrypoint. The
domain clock is frozen when ``FORGESWARM_TEST_MODE=1``, which is the default.
``FsSigner`` is the reference signed-donor client (spec §4.2).
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import sqlite3
import subprocess
import sys
import time
from contextlib import asynccontextmanager, contextmanager
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any, Callable, Iterator

import httpx
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client

import fed_ref
from contract import FED_ENV_VARS, V05_CODES

_PORT = re.compile(r"http://127\.0\.0\.1:(\d+)")
LOG_NAME = "forgeswarm-http.log"
PASS_CMD = 'python -c "import time; time.sleep(0.05)"'
FAIL_CMD = 'python -c "import sys; sys.exit(1)"'
_PROBE = None


def _nested_assertion(exc: BaseException) -> AssertionError | None:
    if isinstance(exc, AssertionError):
        return exc
    if isinstance(exc, BaseExceptionGroup):
        for child in exc.exceptions:
            found = _nested_assertion(child)
            if found is not None:
                return found
    return None


def _walk_exceptions(exc: BaseException):
    yield exc
    if isinstance(exc, BaseExceptionGroup):
        for child in exc.exceptions:
            yield from _walk_exceptions(child)
    cause = exc.__cause__
    if cause is not None and cause is not exc:
        yield from _walk_exceptions(cause)


def _transport_only(exc: BaseException) -> bool:
    if isinstance(exc, BaseExceptionGroup):
        return all(_transport_only(child) for child in exc.exceptions)
    name = type(exc).__name__
    if name in {
        "CancelledError",
        "HTTPStatusError",
        "RequestError",
        "StreamError",
        "RemoteProtocolError",
        "StreamableHTTPError",
        "ReadError",
        "WriteError",
    }:
        return True
    return hasattr(exc, "response")


def _format_http_failure(exc: BaseException) -> str:
    parts = [f"{type(exc).__name__}: {exc}"]
    for item in _walk_exceptions(exc):
        response = getattr(item, "response", None)
        if response is None:
            continue
        retry = response.headers.get("retry-after")
        try:
            snippet = response.text[:180]
        except Exception:
            snippet = ""
        parts.append(f"HTTP {response.status_code} Retry-After={retry} body={snippet}")
    return "; ".join(parts)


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
    for code in sorted(V05_CODES, key=len, reverse=True):
        if code in text:
            return code
    return None


def assert_code(result: Any, code: str) -> None:
    found = result_code(result)
    text = tool_text(result)
    structured = result.structuredContent if isinstance(result.structuredContent, dict) else {}
    matched = found == code or (result.isError and code in text) or structured.get("code") == code
    assert matched, f"expected {code}, isError={result.isError}, body={text[:800]!r}"


async def invoke(session: ClientSession, tool: str, **kwargs: Any) -> Any:
    try:
        return await session.call_tool(tool, kwargs)
    except Exception as exc:
        raise AssertionError(f"{tool} transport error: {type(exc).__name__}: {exc}") from exc


async def call(session: ClientSession, tool: str, **kwargs: Any) -> Any:
    result = await invoke(session, tool, **kwargs)
    assert not result.isError, f"{tool} failed: {tool_text(result)[:800]}"
    return tool_payload(result)


class FsSigner(httpx.Auth):
    """Sign every request with the donor secret (spec §4.2)."""

    requires_request_body = True

    def __init__(self, secret: bytes, agent_id: str, clock: Callable[[], int]) -> None:
        self.secret = secret
        self.agent_id = agent_id
        self.clock = clock

    def auth_flow(self, request: httpx.Request):
        body = request.content if isinstance(request.content, bytes) else bytes(request.content)
        path = request.url.raw_path.decode("ascii")
        ts = int(self.clock())
        nonce = secrets.token_hex(16)
        signature = fed_ref.sign(self.secret, request.method, path, self.agent_id, ts, nonce, body)
        request.headers["X-FS-Agent"] = self.agent_id
        request.headers["X-FS-Timestamp"] = str(ts)
        request.headers["X-FS-Nonce"] = nonce
        request.headers["X-FS-Signature"] = signature
        yield request


class CountingClient(httpx.AsyncClient):
    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self.calls = 0
        self.last: tuple[str, str, dict[str, str], bytes] | None = None
        self.last_response: httpx.Response | None = None
        # First denied response, captured after Auth has signed the request.
        self.denied: tuple[tuple[str, str, dict[str, str], bytes], httpx.Response] | None = None

    async def send(self, request: httpx.Request, *args: Any, **kwargs: Any) -> httpx.Response:
        self.calls += 1
        response = await super().send(request, *args, **kwargs)
        sent = response.request
        body = sent.content if isinstance(sent.content, bytes) else bytes(sent.content or b"")
        headers = {key: value for key, value in sent.headers.items()}
        self.last = (sent.method, str(sent.url), headers, body)
        self.last_response = response
        if response.status_code == 429 and self.denied is None:
            await response.aread()
            self.denied = (self.last, response)
        return response


@asynccontextmanager
async def http_mcp_session(
    mcp_url: str,
    *,
    signer: httpx.Auth | None = None,
    headers: dict[str, str] | None = None,
    client: httpx.AsyncClient | None = None,
):
    owns = client is None
    if client is None:
        timeout = httpx.Timeout(30.0, read=60.0)
        client = CountingClient(timeout=timeout, auth=signer, headers=headers)
    phase = "setup"
    try:
        if owns:
            await client.__aenter__()
        async with streamable_http_client(mcp_url, http_client=client) as (read, write, _sid):
            async with ClientSession(read, write) as session:
                await session.initialize()
                phase = "body"
                yield session
                phase = "cleanup"
    except BaseException as exc:
        if isinstance(exc, (AssertionError, GeneratorExit, KeyboardInterrupt, SystemExit)):
            raise
        found = _nested_assertion(exc)
        if found is not None:
            raise found from exc
        # Closing the stream after a non-2xx response re-raises that HTTP
        # error from the transport task group. The response is already on the
        # client (status, body, Retry-After); do not replace it with a generic
        # session failure.
        if phase != "setup" and _transport_only(exc):
            return
        detail = _format_http_failure(exc)
        if isinstance(exc, Exception):
            raise AssertionError(f"MCP session failed: {detail}") from exc
        raise
    finally:
        if owns:
            await client.__aexit__(None, None, None)


@dataclass
class RunningServer:
    base_url: str
    mcp_url: str
    db_path: Path
    token: str
    log_path: Path
    test_mode: bool
    mode: str
    port: int
    master: bytes | None = None
    key_path: Path | None = None
    hub_unix: int = 0
    proc: Any = field(default=None, repr=False)

    def log_text(self) -> str:
        if not self.log_path.exists():
            return ""
        return self.log_path.read_text(encoding="utf-8", errors="replace")


def iso_unix(text: str) -> int:
    return int(datetime.fromisoformat(text).timestamp())


def write_key(directory: Path, master: bytes, *, mode: int = 0o600) -> Path:
    path = directory / "federation.key"
    path.write_text(master.hex() + "\n", encoding="ascii")
    os.chmod(path, mode)
    return path


def _clean_env(extra: dict[str, str] | None = None) -> dict[str, str]:
    env = os.environ.copy()
    for name in FED_ENV_VARS:
        env.pop(name, None)
    if extra:
        for key, value in extra.items():
            if value is None:
                env.pop(key, None)
            else:
                env[key] = value
    return env


@contextmanager
def start_http_server(
    db_path: Path,
    token: str = "steer-token-v05",
    *,
    test_mode: bool = True,
    mode: str = "off",
    master: bytes | None = None,
    key_mode: int = 0o600,
    extra_env: dict[str, str] | None = None,
    host: str = "127.0.0.1",
) -> Iterator[RunningServer]:
    """Start ``python -m forgeswarm --transport http`` bound to port 0."""
    log_path = db_path.parent / LOG_NAME
    log_handle = log_path.open("w", encoding="utf-8")
    key_path = None
    if mode != "off":
        if master is None:
            master = secrets.token_bytes(32)
        key_path = write_key(db_path.parent, master, mode=key_mode)
    env = _clean_env(extra_env)
    env["PYTHONUNBUFFERED"] = "1"
    env["FORGESWARM_STEER_TOKEN"] = token
    if test_mode:
        env["FORGESWARM_TEST_MODE"] = "1"
    else:
        env.pop("FORGESWARM_TEST_MODE", None)
    if mode != "off":
        env["FORGESWARM_FEDERATION_MODE"] = mode
        env["FORGESWARM_FEDERATION_KEY_FILE"] = str(key_path)
    proc = subprocess.Popen(
        [
            sys.executable,
            "-m",
            "forgeswarm",
            "--transport",
            "http",
            "--host",
            host,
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
        running = RunningServer(
            base_url,
            f"{base_url}/mcp",
            db_path,
            token,
            log_path,
            test_mode,
            mode,
            int(port),
            master,
            key_path,
            0,
            proc,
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
        if test_mode:
            sync_clock(running)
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


def run_cli(
    args: list[str],
    env: dict[str, str],
    *,
    timeout: float = 4,
) -> tuple[int | None, str]:
    """Run a hub process. ``None`` means it was still alive at ``timeout``."""
    proc = subprocess.Popen(
        args,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        env=env,
        stdin=subprocess.DEVNULL,
    )
    try:
        out, _ = proc.communicate(timeout=timeout)
        return proc.returncode, out.decode("utf-8", errors="replace")
    except subprocess.TimeoutExpired:
        proc.kill()
        out, _ = proc.communicate()
        return None, out.decode("utf-8", errors="replace")


def http_request(
    base_url: str,
    method: str,
    path: str,
    *,
    token: str | None = None,
    authorization: str | None = None,
    json_body: Any = None,
    content: bytes | None = None,
    origin: str | None = None,
    params: dict | None = None,
    headers: dict[str, str] | None = None,
    host: str | None = None,
) -> httpx.Response:
    merged: dict[str, str] = dict(headers or {})
    if authorization is not None:
        merged["Authorization"] = authorization
    elif token is not None:
        merged["Authorization"] = f"Bearer {token}"
    if origin is not None:
        merged["Origin"] = origin
    if host is not None:
        merged["Host"] = host
    return httpx.request(
        method,
        f"{base_url}{path}",
        json=json_body,
        content=content,
        headers=merged,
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


def assert_ok(response: httpx.Response) -> dict:
    assert response.status_code == 200, response.text[:500]
    body = response.json()
    assert body.get("ok") is True, body
    return body


def assert_http_code(response: httpx.Response, status: int, code: str) -> dict:
    assert response.status_code == status, (
        f"expected {status} {code}, got {response.status_code}: {response.text[:180]}"
    )
    try:
        body = response.json()
    except ValueError as exc:
        raise AssertionError(
            f"expected JSON {code}, got {response.status_code}: {response.text[:180]}"
        ) from exc
    assert body.get("ok") is False, body
    assert body.get("code") == code, body
    return body


def sync_clock(server: RunningServer) -> int:
    body = assert_ok(steer_post(server.base_url, "/steer/_test/advance", {"seconds": 0}, server.token))
    server.hub_unix = iso_unix(body["now"])
    return server.hub_unix


def advance(server: RunningServer, seconds: int) -> dict:
    body = assert_ok(
        steer_post(server.base_url, "/steer/_test/advance", {"seconds": seconds}, server.token)
    )
    server.hub_unix = iso_unix(body["now"])
    return body


def signer_for(server: RunningServer, secret: bytes, agent_id: str) -> FsSigner:
    return FsSigner(secret, agent_id, lambda: server.hub_unix)


def sign_headers(
    server: RunningServer,
    secret: bytes,
    method: str,
    path: str,
    body: bytes,
    *,
    agent: str,
    ts: int | None = None,
    nonce: str | None = None,
) -> dict[str, str]:
    stamp = server.hub_unix if ts is None else ts
    nonce = nonce or secrets.token_hex(16)
    return {
        "X-FS-Agent": agent,
        "X-FS-Timestamp": str(stamp),
        "X-FS-Nonce": nonce,
        "X-FS-Signature": fed_ref.sign(secret, method, path, agent, stamp, nonce, body),
        "Content-Type": "application/json",
    }


def signed_request(
    server: RunningServer,
    method: str,
    path: str,
    *,
    secret: bytes,
    agent: str,
    body: bytes = b"",
    ts: int | None = None,
    nonce: str | None = None,
    extra_headers: dict[str, str] | None = None,
    host: str | None = None,
    origin: str | None = None,
) -> tuple[httpx.Response, dict[str, str], bytes]:
    headers = sign_headers(server, secret, method, path, body, agent=agent, ts=ts, nonce=nonce)
    if extra_headers:
        headers.update(extra_headers)
    response = http_request(
        server.base_url,
        method,
        path,
        content=body,
        headers=headers,
        host=host,
        origin=origin,
    )
    return response, headers, body


def replay(
    server: RunningServer,
    method: str,
    path: str,
    headers: dict[str, str],
    body: bytes,
) -> httpx.Response:
    return http_request(server.base_url, method, path, content=body, headers=headers)


def create_invite(server: RunningServer, body: dict | None = None) -> dict:
    return assert_ok(steer_post(server.base_url, "/steer/invites", body or {}, server.token))


def enroll(
    server: RunningServer,
    invite_token: str,
    agent_id: str,
    capabilities: list[str] | None = None,
    *,
    origin: str | None = None,
    host: str | None = None,
) -> httpx.Response:
    payload: dict[str, Any] = {"invite_token": invite_token, "agent_id": agent_id}
    if capabilities is not None:
        payload["capabilities"] = capabilities
    return http_request(
        server.base_url,
        "POST",
        "/api/enroll",
        json_body=payload,
        origin=origin,
        host=host,
    )


def enroll_ok(
    server: RunningServer,
    invite_token: str,
    agent_id: str,
    capabilities: list[str] | None = None,
) -> dict:
    return assert_ok(enroll(server, invite_token, agent_id, capabilities))


def fetchall(db_path: Path, sql: str, args: tuple = ()) -> list[dict]:
    conn = sqlite3.connect(db_path, timeout=5)
    conn.row_factory = sqlite3.Row
    try:
        return [dict(row) for row in conn.execute(sql, args).fetchall()]
    except sqlite3.OperationalError as exc:
        raise AssertionError(f"sqlite: {exc}") from exc
    finally:
        conn.close()


def table_names(db_path: Path) -> set[str]:
    rows = fetchall(db_path, "SELECT name FROM sqlite_master WHERE type='table'")
    return {row["name"] for row in rows}


def columns(db_path: Path, table: str) -> list[str]:
    rows = fetchall(db_path, f"PRAGMA table_info({table})")
    return [row["name"] for row in rows]


def count_rows(db_path: Path, table: str) -> int:
    assert table in table_names(db_path), f"missing table {table}"
    return int(fetchall(db_path, f"SELECT COUNT(*) AS n FROM {table}")[0]["n"])


def cell_dump(db_path: Path) -> str:
    conn = sqlite3.connect(db_path, timeout=5)
    try:
        return "\n".join(conn.iterdump())
    finally:
        conn.close()


def task_row(db_path: Path, task_id: int) -> dict:
    rows = fetchall(db_path, "SELECT * FROM tasks WHERE id=?", (task_id,))
    assert rows, f"missing task {task_id}"
    return rows[0]


def fed_events(db_path: Path) -> list[dict]:
    assert "federation_events" in table_names(db_path), "missing table federation_events"
    return fetchall(db_path, "SELECT * FROM federation_events ORDER BY seq")


def audit_kinds(db_path: Path) -> list[str]:
    if "audit_log" not in table_names(db_path):
        return []
    return [row["kind"] for row in fetchall(db_path, "SELECT kind FROM audit_log ORDER BY seq")]


def ledger_logical(db_path: Path) -> list[tuple]:
    if "ledger" not in table_names(db_path):
        return []
    rows = fetchall(
        db_path,
        "SELECT seq, kind, units, actor, subject_id FROM ledger ORDER BY project_id, seq",
    )
    return [(row["seq"], row["kind"], row["units"], row["actor"], row["subject_id"]) for row in rows]


def repo_root() -> Path:
    return Path(__file__).resolve().parents[2]


def load_json(name: str) -> dict:
    path = Path(__file__).resolve().parent / name
    return json.loads(path.read_text(encoding="utf-8"))


def probe_module():
    global _PROBE
    if _PROBE is None:
        path = repo_root() / "acceptance" / "v0.4" / "probe_ref.py"
        spec = importlib_spec(path)
        _PROBE = spec
    return _PROBE


def importlib_spec(path: Path):
    import importlib.util

    spec = importlib.util.spec_from_file_location("forgeswarm_v04_probe_ref", path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load {path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def perfect_answers(agent_id: str, role: str = "implementer", attempt: int = 1) -> list[str]:
    items = probe_module().gen_items(agent_id, role, attempt)
    return [item["expected"] for item in items]


async def register_donor(session: ClientSession, agent_id: str, **kwargs: Any) -> dict:
    return await call(session, "register_donor", agent_id=agent_id, **kwargs)


async def create_project(session: ClientSession, goal: str) -> dict:
    return await call(session, "create_project", goal=goal, constraints="")


async def plan_tasks(session: ClientSession, project_id: int, tasks: list[dict]) -> list[dict]:
    created = await call(session, "submit_plan", project_id=project_id, tasks=tasks)
    return created["created_tasks"]


async def calibrate(session: ClientSession, agent_id: str, secret: str, role: str = "implementer") -> None:
    opened = await call(session, "start_probe", agent_id=agent_id, secret=secret, role=role)
    graded = await call(
        session,
        "submit_probe",
        probe_id=opened["probe_id"],
        agent_id=agent_id,
        secret=secret,
        answers=perfect_answers(agent_id, role),
    )
    assert graded["passed"] is True, graded


def sha256_hex(payload: bytes) -> str:
    return hashlib.sha256(payload).hexdigest()


def decode_lease(token: str) -> dict:
    head = token.rsplit(".", 1)[0]
    raw = fed_ref.b64u_dec(head[len(fed_ref.LEASE_PREFIX):])
    return json.loads(raw)


def secret_bytes(donor_secret_hex: str) -> bytes:
    return bytes.fromhex(donor_secret_hex)
