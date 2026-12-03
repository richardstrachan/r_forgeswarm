"""v0.4 acceptance E: routing HTTP API and console (§7.3–7.4)."""

from __future__ import annotations

import asyncio
import hashlib
import re
from pathlib import Path

from contract import (
    CSRF_ORIGIN,
    CSP_TEMPLATE,
    ROUTING_CALIBRATION_KEYS,
    ROUTING_CONSTANT_KEYS,
    ROUTING_DISPATCH_KEYS,
    ROUTING_DONOR_KEYS,
    ROUTING_EVAL_KEYS,
    ROUTING_PIN_KEYS,
    ROUTING_SCORE_KEYS,
    ROUTING_TOP_KEYS,
    STATE_KEYS,
    UNAUTHORIZED,
    hex64_strings,
)
from support import (
    assert_http_code,
    assert_steer_ok,
    create_project,
    http_mcp_session,
    http_request,
    register_donor,
    start_http_server,
    steer_post,
)

_NONCE = re.compile(r"script-src 'nonce-([^']+)'")
_FORBIDDEN_DOM = re.compile(r"innerHTML|insertAdjacentHTML|document\.write")


def test_e01_routing_payload_shape(tmp_path: Path) -> None:
    asyncio.run(_e01(tmp_path))


async def _e01(tmp_path: Path) -> None:
    with start_http_server(tmp_path / "swarm.db") as server:
        async with http_mcp_session(server.mcp_url) as session:
            await register_donor(session, "bravo")
            await register_donor(session, "alpha")
        response = http_request(server.base_url, "GET", "/api/routing")
        assert response.status_code == 200, response.text[:400]
        body = response.json()
        assert set(body) == set(ROUTING_TOP_KEYS)
        assert set(body["constants"]) == set(ROUTING_CONSTANT_KEYS)
        assert isinstance(body["dispatch_count"], int)
        assert isinstance(body["score_head"], str) and len(body["score_head"]) == 64
        ids = [row["agent_id"] for row in body["donors"]]
        assert ids == sorted(ids) == ["alpha", "bravo"]
        for donor in body["donors"]:
            assert set(donor) == set(ROUTING_DONOR_KEYS)
            assert set(donor["calibration"]) == {"planner", "implementer", "reviewer"}
            for role in donor["calibration"].values():
                assert set(role) == set(ROUTING_CALIBRATION_KEYS)
            assert set(donor["scores"]) == {"planner", "implementer", "reviewer"}
            for score in donor["scores"].values():
                assert set(score) == set(ROUTING_SCORE_KEYS)
            assert donor["pin"] is None or set(donor["pin"]) == set(ROUTING_PIN_KEYS)
            assert set(donor["next_eval"]) == set(ROUTING_EVAL_KEYS)
            assert set(donor["next_dispatch"]) == set(ROUTING_DISPATCH_KEYS)


def test_e02_state_key_set_matches_v03(tmp_path: Path) -> None:
    asyncio.run(_e02(tmp_path))


async def _e02(tmp_path: Path) -> None:
    with start_http_server(tmp_path / "swarm.db") as server:
        async with http_mcp_session(server.mcp_url) as session:
            await create_project(session, "state")
        response = http_request(server.base_url, "GET", "/api/state")
        assert response.status_code == 200
        body = response.json()
        assert set(body) == {"ok", *STATE_KEYS}


def test_e03_console_routing_section_and_csp(tmp_path: Path) -> None:
    with start_http_server(tmp_path / "swarm.db") as server:
        page = http_request(server.base_url, "GET", "/")
    assert page.status_code == 200
    policy = page.headers["content-security-policy"]
    match = _NONCE.search(policy)
    assert match, policy
    assert policy == CSP_TEMPLATE.format(nonce=match.group(1))
    assert "unsafe-inline" not in policy
    for testid in (
        "routing",
        "routing-donor",
        "routing-scores",
        "routing-calibration",
        "routing-pin",
        "routing-cooldown",
        "routing-next",
        "steer-pin-release",
    ):
        assert f'data-testid="{testid}"' in page.text
    assert "/api/routing" in page.text
    assert _FORBIDDEN_DOM.search(page.text) is None
    assert not any(key.lower().startswith("access-control-") for key in page.headers)


def test_e04_routing_responses_hide_secrets(tmp_path: Path) -> None:
    asyncio.run(_e04(tmp_path))


async def _e04(tmp_path: Path) -> None:
    with start_http_server(tmp_path / "swarm.db") as server:
        async with http_mcp_session(server.mcp_url) as session:
            donor = await register_donor(session, "worker")
            secret = donor["secret"]
        digest = hashlib.sha256(secret.encode("ascii")).hexdigest()
        page = http_request(server.base_url, "GET", "/")
        state = http_request(server.base_url, "GET", "/api/state")
        routing = http_request(server.base_url, "GET", "/api/routing")
        for response in (page, state, routing):
            assert secret not in response.text
            assert digest not in response.text
        assert routing.status_code == 200, routing.text[:300]
        body = routing.json()
        assert "secret" not in routing.text
        leaked = [item for item in hex64_strings(routing.text) if item != body["score_head"]]
        assert leaked == []


def test_e05_new_routes_keep_bearer_and_csrf(tmp_path: Path) -> None:
    asyncio.run(_e05(tmp_path))


async def _e05(tmp_path: Path) -> None:
    with start_http_server(tmp_path / "swarm.db") as server:
        async with http_mcp_session(server.mcp_url) as session:
            project = await create_project(session, "guard")
        for path, body in (
            ("/steer/routing", {"project_id": project["id"], "enabled": True}),
            ("/steer/donor-pin-release", {"agent_id": "worker"}),
        ):
            missing = steer_post(server.base_url, path, body, None)
            assert_http_code(missing, 401, UNAUTHORIZED)
            foreign = steer_post(
                server.base_url, path, body, server.token, origin="http://evil.example"
            )
            assert_http_code(foreign, 403, CSRF_ORIGIN)
            assert not any(key.lower().startswith("access-control-") for key in foreign.headers)
        routing = http_request(server.base_url, "GET", "/api/routing")
        assert not any(key.lower().startswith("access-control-") for key in routing.headers)


def test_e06_routing_toggle(tmp_path: Path) -> None:
    asyncio.run(_e06(tmp_path))


async def _e06(tmp_path: Path) -> None:
    db = tmp_path / "swarm.db"
    with start_http_server(db) as server:
        async with http_mcp_session(server.mcp_url) as session:
            project = await create_project(session, "toggle")
            missing = steer_post(
                server.base_url,
                "/steer/routing",
                {"project_id": 99999, "enabled": True},
                server.token,
            )
            assert missing.status_code == 400
            enabled = assert_steer_ok(
                steer_post(
                    server.base_url,
                    "/steer/routing",
                    {"project_id": project["id"], "enabled": True},
                    server.token,
                )
            )
            assert enabled["ok"] is True
            from support import fetchall

            flag = fetchall(db, "SELECT routing_enabled FROM projects WHERE id=?", (project["id"],))
            assert flag[0]["routing_enabled"] == 1
            assert_steer_ok(
                steer_post(
                    server.base_url,
                    "/steer/routing",
                    {"project_id": project["id"], "enabled": False},
                    server.token,
                )
            )
            flag = fetchall(db, "SELECT routing_enabled FROM projects WHERE id=?", (project["id"],))
            assert flag[0]["routing_enabled"] == 0
