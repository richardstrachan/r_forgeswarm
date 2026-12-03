"""v0.5 acceptance E: remote-safe HTTP and the console (§7, §12)."""

from __future__ import annotations

import asyncio
import hashlib
import re
from pathlib import Path

import httpx

from contract import (
    BODY_TOO_LARGE,
    CSP_TEMPLATE,
    CSRF_ORIGIN,
    FED_PANEL_TESTIDS,
    FED_STATE_KEYS,
    HOST_NOT_ALLOWED,
    HTTPS_REQUIRED,
    NOT_READY,
    PREFLIGHT_HEADERS,
    PREFLIGHT_MAX_AGE,
    PREFLIGHT_METHODS,
    ROUTING_TOP_KEYS,
    SIGNATURE_REQUIRED,
    STATE_KEYS,
)
from support import (
    assert_http_code,
    assert_ok,
    create_invite,
    create_project,
    enroll_ok,
    fed_events,
    fetchall,
    http_mcp_session,
    http_request,
    plan_tasks,
    run_cli,
    signed_request,
    start_http_server,
    steer_post,
    _clean_env,
    sha256_hex,
)
import sys


def test_e01_mode_off_keeps_the_v04_host_behavior(tmp_path: Path) -> None:
    with start_http_server(tmp_path / "swarm.db", mode="off") as server:
        page = http_request(server.base_url, "GET", "/", host="evil.example")
        assert page.status_code == 200
        state = assert_ok(http_request(server.base_url, "GET", "/api/federation"))
        assert state["mode"] == "off"
        health = assert_ok(http_request(server.base_url, "GET", "/healthz"))
        assert health == {"ok": True}


def test_e02_explicit_host_allowlist(tmp_path: Path) -> None:
    with start_http_server(
        tmp_path / "swarm.db",
        mode="off",
        extra_env={"FORGESWARM_ALLOWED_HOSTS": "hub.example.org"},
    ) as server:
        ok = http_request(server.base_url, "GET", "/", host="hub.example.org:443")
        assert ok.status_code == 200
        for path in ("/", "/api/state", "/mcp", "/steer/pause"):
            denied = http_request(
                server.base_url,
                "GET" if path != "/steer/pause" else "POST",
                path,
                host=f"127.0.0.1:{server.port}",
                token=server.token if path == "/steer/pause" else None,
                json_body={"project_id": 1} if path == "/steer/pause" else None,
            )
            assert_http_code(denied, 421, HOST_NOT_ALLOWED)


def test_e03_default_allowlist_is_loopback(tmp_path: Path) -> None:
    with start_http_server(tmp_path / "swarm.db", mode="optional") as server:
        ok = http_request(server.base_url, "GET", "/", host=f"localhost:{server.port}")
        assert ok.status_code == 200
        denied = http_request(server.base_url, "GET", "/", host="evil.example")
        assert_http_code(denied, 421, HOST_NOT_ALLOWED)


def test_e04_origin_allowlist_echoes_the_origin(tmp_path: Path) -> None:
    with start_http_server(tmp_path / "swarm.db", mode="optional") as server:
        for path in ("/mcp", "/api/enroll", "/api/federation"):
            denied = http_request(
                server.base_url, "POST" if path != "/api/federation" else "GET", path,
                origin="https://evil.example", json_body={} if path != "/api/federation" else None,
            )
            assert_http_code(denied, 403, CSRF_ORIGIN)
    with start_http_server(
        tmp_path / "allow.db",
        mode="optional",
        extra_env={"FORGESWARM_ALLOWED_ORIGINS": "https://console.example.org"},
    ) as server:
        response = http_request(
            server.base_url, "GET", "/api/federation", origin="https://console.example.org"
        )
        assert response.status_code == 200
        assert response.headers["Access-Control-Allow-Origin"] == "https://console.example.org"
        assert "Origin" in response.headers["Vary"]
        assert response.headers["Access-Control-Allow-Origin"] != "*"
        assert "Access-Control-Allow-Credentials" not in response.headers


def test_e05_preflight_and_star_origin(tmp_path: Path) -> None:
    with start_http_server(
        tmp_path / "swarm.db",
        mode="optional",
        extra_env={"FORGESWARM_ALLOWED_ORIGINS": "https://console.example.org"},
    ) as server:
        ok = httpx.request(
            "OPTIONS",
            server.base_url + "/api/federation",
            headers={
                "Origin": "https://console.example.org",
                "Access-Control-Request-Method": "GET",
            },
            timeout=30,
        )
        assert ok.status_code == 204
        assert ok.headers["Access-Control-Allow-Methods"] == PREFLIGHT_METHODS
        assert ok.headers["Access-Control-Allow-Headers"] == PREFLIGHT_HEADERS
        assert ok.headers["Access-Control-Max-Age"] == PREFLIGHT_MAX_AGE
        foreign = httpx.request(
            "OPTIONS",
            server.base_url + "/api/federation",
            headers={"Origin": "https://evil.example", "Access-Control-Request-Method": "GET"},
            timeout=30,
        )
        assert_http_code(foreign, 403, CSRF_ORIGIN)
    env = _clean_env(
        {
            "FORGESWARM_FEDERATION_MODE": "optional",
            "FORGESWARM_ALLOWED_ORIGINS": "https://ok.example,*",
            "FORGESWARM_TEST_MODE": "1",
            "FORGESWARM_STEER_TOKEN": "t",
        }
    )
    key = tmp_path / "federation.key"
    key.write_text("ab" * 32 + "\n", encoding="ascii")
    key.chmod(0o600)
    env["FORGESWARM_FEDERATION_KEY_FILE"] = str(key)
    code, output = run_cli(
        [sys.executable, "-m", "forgeswarm", "--transport", "http", "--port", "0", "--db", str(tmp_path / "bad.db")],
        env,
    )
    assert code == 2
    assert "CONFIG_INVALID" in output.splitlines()[0]


def test_e06_https_required_ignores_untrusted_forwarding(tmp_path: Path) -> None:
    with start_http_server(
        tmp_path / "swarm.db", mode="off", extra_env={"FORGESWARM_REQUIRE_HTTPS": "1"}
    ) as server:
        health = assert_ok(http_request(server.base_url, "GET", "/healthz"))
        assert health["ok"] is True
        denied = http_request(server.base_url, "GET", "/")
        assert_http_code(denied, 403, HTTPS_REQUIRED)
        forwarded = http_request(
            server.base_url, "GET", "/", headers={"X-Forwarded-Proto": "https"}
        )
        assert_http_code(forwarded, 403, HTTPS_REQUIRED)


def test_e07_trusted_proxy_honors_forwarded_proto(tmp_path: Path) -> None:
    with start_http_server(
        tmp_path / "swarm.db",
        mode="off",
        extra_env={
            "FORGESWARM_REQUIRE_HTTPS": "1",
            "FORGESWARM_TRUST_PROXY": "127.0.0.1/32",
        },
    ) as server:
        allowed = http_request(
            server.base_url, "GET", "/", headers={"X-Forwarded-Proto": "https"}
        )
        assert allowed.status_code == 200
        assert allowed.headers["Strict-Transport-Security"] == "max-age=31536000"
        denied = http_request(
            server.base_url, "GET", "/", headers={"X-Forwarded-Proto": "http"}
        )
        assert_http_code(denied, 403, HTTPS_REQUIRED)
        mixed = http_request(
            server.base_url, "GET", "/", headers={"X-Forwarded-Proto": "https, http"}
        )
        assert mixed.status_code == 200
        assert mixed.headers["Strict-Transport-Security"] == "max-age=31536000"


def test_e08_federation_state_shape(tmp_path: Path) -> None:
    db = tmp_path / "swarm.db"
    with start_http_server(db, mode="optional") as server:
        create_invite(server)
        enroll_ok(server, create_invite(server)["invite_token"], "donor-a")
        body = assert_ok(http_request(server.base_url, "GET", "/api/federation"))
        assert set(body) == set(FED_STATE_KEYS)
        assert body["version"] == "0.5"
        assert body["signing_scheme"] == "FS-HMAC-SHA256-v1"
        assert body["lease_scheme"] == "fsl1"
        assert body["donors"]["active"] == 1
        assert body["invites"]["active"] == 1
        assert body["events"]["count"] == len(fed_events(db))
        foreign = http_request(
            server.base_url, "GET", "/api/federation", origin="https://evil.example"
        )
        assert_http_code(foreign, 403, CSRF_ORIGIN)


def test_e09_readiness_can_be_forced(tmp_path: Path) -> None:
    with start_http_server(tmp_path / "off.db", mode="off") as server:
        body = assert_ok(http_request(server.base_url, "GET", "/readyz"))
        assert set(body) == {"ok", "db", "federation"}
        assert body["federation"] == "off"
    with start_http_server(tmp_path / "on.db", mode="optional") as server:
        body = assert_ok(http_request(server.base_url, "GET", "/readyz"))
        assert body["federation"] == "ready"
        assert_ok(
            steer_post(server.base_url, "/steer/_test/fail-ready", {"fail": True}, server.token)
        )
        failed = http_request(server.base_url, "GET", "/readyz")
        assert_http_code(failed, 503, NOT_READY)


def test_e10_console_federation_panel(tmp_path: Path) -> None:
    with start_http_server(tmp_path / "swarm.db", mode="optional") as server:
        page = http_request(server.base_url, "GET", "/")
        assert page.status_code == 200
        html = page.text
        assert 'data-testid="federation-panel"' in html
        for testid in FED_PANEL_TESTIDS:
            assert f'data-testid="{testid}"' in html
        csp = page.headers["Content-Security-Policy"]
        match = re.search(r"nonce-([^';]+)", csp)
        assert match
        assert csp == CSP_TEMPLATE.format(nonce=match.group(1))
        assert not re.search(r"innerHTML|outerHTML|insertAdjacentHTML|document\.write", html)
        assert "http://" not in html and "https://" not in html


def test_e11_responses_and_logs_hide_secrets(tmp_path: Path) -> None:
    asyncio.run(_e11(tmp_path))


async def _e11(tmp_path: Path) -> None:
    db = tmp_path / "swarm.db"
    errors: list[str] = []
    with start_http_server(db, mode="optional") as server:
        async with http_mcp_session(server.mcp_url) as session:
            project = await create_project(session, "hygiene")
            await plan_tasks(session, project["id"], [{"title": "slice", "role": "any"}])
        invite = create_invite(server)
        enrolled = enroll_ok(server, invite["invite_token"], "donor-a")
        bad = http_request(
            server.base_url, "POST", "/steer/invites", token="nope", json_body={}
        )
        errors.append(bad.text)
        errors.append(enroll(server_token := server, "not-a-token", "zzz").text)
        pages = [
            http_request(server.base_url, "GET", "/").text,
            http_request(server.base_url, "GET", "/api/state").text,
            http_request(server.base_url, "GET", "/api/routing").text,
            http_request(server.base_url, "GET", "/api/federation").text,
            http_request(server.base_url, "GET", "/steer/invites", token=server.token).text,
            http_request(server.base_url, "GET", "/steer/federation/events", token=server.token).text,
            server.log_text(),
        ]
        digest = fetchall(db, "SELECT token_digest FROM federation_invites")[0]["token_digest"]
        secret_enc = fetchall(db, "SELECT secret_enc FROM donor_federation")[0]["secret_enc"]
        banned = [
            invite["invite_token"],
            enrolled["donor_secret"],
            digest,
            secret_enc,
            server.master.hex(),
            server.token,
        ]
        blob = "\n".join(pages + errors)
        for secret in banned:
            assert secret not in blob
        assert server_token.token == server.token


def enroll(server, token: str, agent: str):
    from support import enroll as enroll_http

    return enroll_http(server, token, agent)


def test_e12_state_and_routing_keys_stay_stable(tmp_path: Path) -> None:
    for mode in ("off", "optional", "required"):
        with start_http_server(tmp_path / f"{mode}.db", mode=mode) as server:
            state = assert_ok(http_request(server.base_url, "GET", "/api/state"))
            assert set(state) == {"ok", *STATE_KEYS}
            routing = http_request(server.base_url, "GET", "/api/routing")
            assert routing.status_code == 200
            assert set(routing.json()) == set(ROUTING_TOP_KEYS)


def test_e13_required_mode_authenticates_artifacts(tmp_path: Path) -> None:
    payload = b"artifact-bytes"
    digest = sha256_hex(payload)
    with start_http_server(tmp_path / "swarm.db", mode="required") as server:
        unsigned = http_request(server.base_url, "PUT", f"/artifacts/{digest}", content=payload)
        assert_http_code(unsigned, 401, SIGNATURE_REQUIRED)
        unread = http_request(server.base_url, "GET", f"/artifacts/{digest}")
        assert_http_code(unread, 401, SIGNATURE_REQUIRED)
        enrolled = enroll_ok(server, create_invite(server)["invite_token"], "donor-a")
        secret = bytes.fromhex(enrolled["donor_secret"])
        stored, _, _ = signed_request(
            server, "PUT", f"/artifacts/{digest}", secret=secret, agent="donor-a", body=payload
        )
        assert stored.status_code == 200
        fetched, _, _ = signed_request(
            server, "GET", f"/artifacts/{digest}", secret=secret, agent="donor-a", body=b""
        )
        assert fetched.status_code == 200
        assert fetched.content == payload
        steward = http_request(
            server.base_url, "GET", f"/artifacts/{digest}", token=server.token
        )
        assert steward.status_code == 200
        assert steward.content == payload
        assert hashlib.sha256(payload).hexdigest() == digest


def test_e14_oversized_signed_body_is_rejected(tmp_path: Path) -> None:
    db = tmp_path / "swarm.db"
    with start_http_server(db, mode="required") as server:
        enrolled = enroll_ok(server, create_invite(server)["invite_token"], "donor-a")
        secret = bytes.fromhex(enrolled["donor_secret"])
        blob = b"x" * 4194305
        response, _, _ = signed_request(
            server, "POST", "/mcp", secret=secret, agent="donor-a", body=blob
        )
        assert_http_code(response, 413, BODY_TOO_LARGE)
        assert "federation_nonces" not in {
            row["name"]
            for row in fetchall(db, "SELECT name FROM sqlite_master WHERE type='table'")
        } or count_from(db) == 0


def count_from(db: Path) -> int:
    from support import count_rows

    if "federation_nonces" not in {
        row["name"] for row in fetchall(db, "SELECT name FROM sqlite_master WHERE type='table'")
    }:
        return 0
    return count_rows(db, "federation_nonces")
