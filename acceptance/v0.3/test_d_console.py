"""v0.3 acceptance D: the console, CSRF, and a non-blocking ``run_checks``.

``GET /`` is self-contained HTML. State-changing routes refuse a foreign
Origin. ``run_checks`` must leave the ASGI loop free to answer ``GET /``,
including when the command itself calls back into this server.
"""

from __future__ import annotations

import asyncio
import re
import time
from pathlib import Path

from contract import CSRF_ORIGIN
from support import (
    assert_http_code,
    call,
    http_mcp_session,
    http_request,
    load_steering_spec,
    start_http_server,
    steer_post,
    tool_payload,
)

_NONCE = re.compile(r"script-src 'nonce-([^']+)'")


def test_console_has_nonce_csp_and_no_external_urls(tmp_path: Path):
    spec = load_steering_spec()["dashboard"]
    db_path = tmp_path / "swarm.db"
    with start_http_server(db_path) as server:
        first = http_request(server.base_url, "GET", "/")
        second = http_request(server.base_url, "GET", "/")
    assert first.status_code == 200
    assert first.headers.get("content-type", "").startswith("text/html")
    assert "content-security-policy" in first.headers
    policy = first.headers["content-security-policy"]
    match = _NONCE.search(policy)
    assert match, policy
    nonce = match.group(1)
    assert f"style-src 'nonce-{nonce}'" in policy
    assert "unsafe-inline" not in policy
    assert f'nonce="{nonce}"' in first.text
    assert "/api/state" in first.text
    assert "http://" not in first.text
    assert "https://" not in first.text
    for testid in spec["required_testids"]:
        assert f'data-testid="{testid}"' in first.text or f"data-testid='{testid}'" in first.text
    second_policy = second.headers.get("content-security-policy", "")
    second_nonce = _NONCE.search(second_policy)
    assert second_nonce
    assert second_nonce.group(1) != nonce


def test_api_state_is_json(tmp_path: Path):
    asyncio.run(_state(tmp_path))


async def _state(tmp_path: Path) -> None:
    db_path = tmp_path / "swarm.db"
    with start_http_server(db_path) as server:
        async with http_mcp_session(server.mcp_url) as session:
            project = await call(session, "create_project", goal="visible", constraints="none")
        response = http_request(server.base_url, "GET", "/api/state")
        assert response.status_code == 200
        assert response.headers.get("content-type", "").startswith("application/json")
        body = response.json()
        assert body["ok"] is True
        for key in ("projects", "donors", "proposals", "artifacts", "refs"):
            assert isinstance(body[key], list), key
        assert any(row["id"] == project["id"] and row["goal"] == "visible" for row in body["projects"])
        assert "secret" not in response.text


def test_mismatched_origin_is_csrf(tmp_path: Path):
    asyncio.run(_csrf(tmp_path))


async def _csrf(tmp_path: Path) -> None:
    db_path = tmp_path / "swarm.db"
    with start_http_server(db_path) as server:
        async with http_mcp_session(server.mcp_url) as session:
            project = await call(session, "create_project", goal="csrf", constraints="")
        project_id = project["id"]
        evil = steer_post(
            server.base_url,
            "/steer/pause",
            {"project_id": project_id},
            server.token,
            origin="http://evil.example",
        )
        assert_http_code(evil, 403, CSRF_ORIGIN)
        assert not any(key.lower().startswith("access-control-") for key in evil.headers)
        host = server.base_url.split("://", 1)[1]
        allowed = steer_post(
            server.base_url,
            "/steer/pause",
            {"project_id": project_id},
            server.token,
            origin=f"http://{host}",
        )
        assert allowed.status_code == 200
        cleared = steer_post(
            server.base_url,
            "/steer/resume",
            {"project_id": project_id},
            server.token,
        )
        assert cleared.status_code == 200


def test_responses_omit_cors_headers(tmp_path: Path):
    db_path = tmp_path / "swarm.db"
    with start_http_server(db_path) as server:
        page = http_request(server.base_url, "GET", "/")
        denied = steer_post(server.base_url, "/steer/pause", {"project_id": 1}, None)
        assert page.status_code == 200
        assert denied.status_code == 401
        for response in (page, denied):
            assert not any(key.lower().startswith("access-control-") for key in response.headers)


def test_cookies_are_not_credentials(tmp_path: Path):
    asyncio.run(_cookies(tmp_path))


async def _cookies(tmp_path: Path) -> None:
    db_path = tmp_path / "swarm.db"
    with start_http_server(db_path) as server:
        async with http_mcp_session(server.mcp_url) as session:
            project = await call(session, "create_project", goal="cookie", constraints="")
        body = {"project_id": project["id"]}
        cooked = http_request(
            server.base_url,
            "POST",
            "/steer/pause",
            json_body=body,
            cookie=f"session={server.token}",
        )
        assert cooked.status_code == 401
        both = http_request(
            server.base_url,
            "POST",
            "/steer/pause",
            token=server.token,
            json_body=body,
            cookie="session=not-the-token",
        )
        assert both.status_code == 200


def test_run_checks_does_not_block_the_event_loop(tmp_path: Path):
    asyncio.run(_responsive(tmp_path))


async def _responsive(tmp_path: Path) -> None:
    db_path = tmp_path / "swarm.db"
    nap = tmp_path / "nap.py"
    nap.write_text(
        "import pathlib\n"
        "import time\n"
        "pathlib.Path('ready').write_text('1', encoding='utf-8')\n"
        "time.sleep(0.5)\n"
        "pathlib.Path('done').write_text('1', encoding='utf-8')\n",
        encoding="utf-8",
    )
    with start_http_server(db_path) as server:
        fetch = tmp_path / "fetch_root.py"
        fetch.write_text(
            "import urllib.request\n"
            f"urllib.request.urlopen({server.base_url + '/'!r}, timeout=2).read()\n",
            encoding="utf-8",
        )
        async with http_mcp_session(server.mcp_url) as session:
            project = await call(session, "create_project", goal="loop", constraints="")
            plan = await call(
                session,
                "submit_plan",
                project_id=project["id"],
                tasks=[{"title": "check"}],
            )
            task_id = plan["created_tasks"][0]["id"]
            await call(session, "claim_task", task_id=task_id, agent_id="impl-1")

            async def run(command: str):
                async with http_mcp_session(server.mcp_url) as worker:
                    return await worker.call_tool(
                        "run_checks",
                        {
                            "task_id": task_id,
                            "command": command,
                            "cwd": str(tmp_path),
                            "timeout_seconds": 3,
                            "agent_id": "impl-1",
                        },
                    )

            sleeping = asyncio.create_task(run("python nap.py"))
            for _ in range(40):
                if (tmp_path / "ready").exists():
                    break
                await asyncio.sleep(0.05)
            assert (tmp_path / "ready").exists(), "run_checks never started the command"
            started = time.monotonic()
            page = await asyncio.to_thread(lambda: http_request(server.base_url, "GET", "/"))
            elapsed = time.monotonic() - started
            assert page.status_code == 200
            assert elapsed < 0.3, elapsed
            assert not (tmp_path / "done").exists()
            slept = await sleeping
            assert not slept.isError, slept
            callback = await run("python fetch_root.py")
            assert not callback.isError, callback
            assert tool_payload(callback)["passed"] is True
