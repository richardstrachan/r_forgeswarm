"""v0.5 acceptance A: invites and enrollment (§3, §12)."""

from __future__ import annotations

import asyncio
import hashlib
import json
import secrets
import threading
from pathlib import Path

import fed_ref
from contract import (
    ENROLL_EVENT_KEYS,
    ENROLL_KEYS,
    FED_PARAM_INVALID,
    FEDERATION_DISABLED,
    INVITE_EXHAUSTED,
    INVITE_EXPIRED,
    INVITE_INVALID,
    INVITE_PUBLIC_KEYS,
    INVITE_REVOKED,
    QUOTA_KEYS,
    TIER_WEIGHTS,
    UNAUTHORIZED,
    CSRF_ORIGIN,
    DUPLICATE,
)
from support import (
    advance,
    assert_http_code,
    assert_ok,
    call,
    cell_dump,
    count_rows,
    create_invite,
    enroll,
    enroll_ok,
    fed_events,
    fetchall,
    http_mcp_session,
    http_request,
    iso_unix,
    register_donor,
    signed_request,
    start_http_server,
    table_names,
)


def _digest_ok(server, token: str, digest: str) -> None:
    assert digest == fed_ref.invite_digest(server.master, token)


def test_a01_invite_defaults(tmp_path: Path) -> None:
    db = tmp_path / "swarm.db"
    with start_http_server(db, mode="optional") as server:
        before = server.hub_unix
        created = create_invite(server)
        token = created["invite_token"]
        invite = created["invite"]
        assert fed_ref.INVITE_RE.fullmatch(token)
        assert invite["max_uses"] == 1
        assert invite["uses"] == 0
        assert invite["remaining"] == 1
        assert invite["status"] == "active"
        assert iso_unix(invite["expires_at"]) - before == 86400
        rows = fetchall(db, "SELECT * FROM federation_invites")
        assert len(rows) == 1
        _digest_ok(server, token, rows[0]["token_digest"])
        assert token not in cell_dump(db)


def test_a02_invite_public_shape(tmp_path: Path) -> None:
    asyncio.run(_a02(tmp_path))


async def _a02(tmp_path: Path) -> None:
    db = tmp_path / "swarm.db"
    with start_http_server(db, mode="optional") as server:
        active = create_invite(server)
        revoked = create_invite(server)
        assert_ok(
            http_request(
                server.base_url,
                "POST",
                f"/steer/invites/{revoked['invite']['id']}/revoke",
                token=server.token,
                json_body={"reason": "nope"},
            )
        )
        expiring = create_invite(server, {"expires_in_seconds": 2})
        advance(server, 2)
        burned = create_invite(server, {"max_uses": 1})
        enroll_ok(server, burned["invite_token"], "burned-donor")
        fresh = create_invite(server)
        listed = assert_ok(
            http_request(server.base_url, "GET", "/steer/invites", token=server.token)
        )
        assert [row["id"] for row in listed["invites"]] == [
            active["invite"]["id"],
            fresh["invite"]["id"],
        ]
        inactive = assert_ok(
            http_request(
                server.base_url,
                "GET",
                "/steer/invites",
                token=server.token,
                params={"include_inactive": "1"},
            )
        )
        by_id = {row["id"]: row for row in inactive["invites"]}
        assert [row["id"] for row in inactive["invites"]] == sorted(by_id)
        assert by_id[active["invite"]["id"]]["status"] == "active"
        assert by_id[revoked["invite"]["id"]]["status"] == "revoked"
        assert by_id[expiring["invite"]["id"]]["status"] == "expired"
        assert by_id[burned["invite"]["id"]]["status"] == "exhausted"
        assert by_id[fresh["invite"]["id"]]["status"] == "active"
        blob = json.dumps(inactive)
        for row in inactive["invites"]:
            assert set(row) == set(INVITE_PUBLIC_KEYS)
            assert set(row["quota"]) == set(QUOTA_KEYS)
        assert active["invite_token"] not in blob
        assert "token_digest" not in blob
        async with http_mcp_session(
            server.mcp_url, headers={"Authorization": f"Bearer {server.token}"}
        ) as session:
            mcp_rows = await call(session, "list_invites", include_inactive=True)
        assert [row["id"] for row in mcp_rows["invites"]] == [row["id"] for row in inactive["invites"]]
        assert json.dumps(mcp_rows).find(active["invite_token"]) < 0


def test_a03_invite_auth_and_mode(tmp_path: Path) -> None:
    with start_http_server(tmp_path / "off.db", mode="off") as server:
        missing = http_request(server.base_url, "POST", "/steer/invites", json_body={})
        assert_http_code(missing, 401, UNAUTHORIZED)
        wrong = http_request(
            server.base_url, "POST", "/steer/invites", token="nope", json_body={}
        )
        assert_http_code(wrong, 401, UNAUTHORIZED)
        disabled = http_request(
            server.base_url, "POST", "/steer/invites", token=server.token, json_body={}
        )
        assert_http_code(disabled, 409, FEDERATION_DISABLED)
        listed = http_request(server.base_url, "GET", "/steer/invites", token=server.token)
        assert_http_code(listed, 409, FEDERATION_DISABLED)
    with start_http_server(tmp_path / "on.db", mode="optional") as server:
        foreign = http_request(
            server.base_url,
            "POST",
            "/steer/invites",
            token=server.token,
            json_body={},
            origin="https://evil.example",
        )
        assert_http_code(foreign, 403, CSRF_ORIGIN)


def test_a04_invalid_invite_params(tmp_path: Path) -> None:
    db = tmp_path / "swarm.db"
    bodies = [
        {"expires_in_seconds": 0},
        {"expires_in_seconds": 2592001},
        {"expires_in_seconds": "60"},
        {"expires_in_seconds": True},
        {"max_uses": 0},
        {"max_uses": 1001},
        {"initial_tier": "tier2"},
        {"initial_tier": "x"},
        {"quota": {"nope": 1}},
        {"quota": {"call_cap": -1}},
        {"capabilities": "spec"},
        {"agent_id": "has space"},
    ]
    with start_http_server(db, mode="optional") as server:
        for body in bodies:
            response = http_request(
                server.base_url, "POST", "/steer/invites", token=server.token, json_body=body
            )
            assert_http_code(response, 400, FED_PARAM_INVALID)
            assert count_rows(db, "federation_invites") == 0
            assert count_rows(db, "federation_events") == 0


def test_a05_enroll_seals_the_secret(tmp_path: Path) -> None:
    db = tmp_path / "swarm.db"
    with start_http_server(db, mode="optional") as server:
        token = create_invite(server)["invite_token"]
        body = enroll_ok(server, token, "donor-a")
        assert set(body) == set(ENROLL_KEYS)
        assert set(body["signing"]) == {"scheme", "skew_seconds", "headers"}
        assert body["signing"]["scheme"] == "FS-HMAC-SHA256-v1"
        secret = body["donor_secret"]
        assert len(secret) == 64 and secret == secret.lower()
        int(secret, 16)
        assert body["secret_epoch"] == 1
        assert body["tier"] == "tier0"
        assert body["weight"] == TIER_WEIGHTS["tier0"]
        donor = fetchall(db, "SELECT * FROM donors WHERE agent_id=?", ("donor-a",))[0]
        assert donor["secret_sha256"] == hashlib.sha256(secret.encode()).hexdigest()
        fed = fetchall(db, "SELECT * FROM donor_federation WHERE agent_id=?", ("donor-a",))[0]
        opened = fed_ref.open_env(server.master, "donor-a", 1, fed["secret_enc"])
        assert opened == bytes.fromhex(secret)
        assert secret not in cell_dump(db)


def test_a06_single_use_invite(tmp_path: Path) -> None:
    db = tmp_path / "swarm.db"
    with start_http_server(db, mode="optional") as server:
        token = create_invite(server)["invite_token"]
        enroll_ok(server, token, "one")
        second = enroll(server, token, "two")
        assert_http_code(second, 403, INVITE_EXHAUSTED)
        assert fetchall(db, "SELECT uses FROM federation_invites")[0]["uses"] == 1


def test_a07_max_uses_and_concurrency(tmp_path: Path) -> None:
    db = tmp_path / "swarm.db"
    with start_http_server(db, mode="optional") as server:
        token = create_invite(server, {"max_uses": 3})["invite_token"]
        for index in range(3):
            enroll_ok(server, token, f"seq-{index}")
        assert_http_code(enroll(server, token, "seq-3"), 403, INVITE_EXHAUSTED)
        fresh = create_invite(server, {"max_uses": 3})["invite_token"]
        results: list[int] = []
        lock = threading.Lock()

        def worker(index: int) -> None:
            response = enroll(server, fresh, f"race-{index}")
            with lock:
                results.append(response.status_code)

        threads = [threading.Thread(target=worker, args=(index,)) for index in range(8)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        assert results.count(200) == 3
        assert fetchall(db, "SELECT uses FROM federation_invites WHERE max_uses=3")[-1]["uses"] == 3


def test_a08_expiry_boundary(tmp_path: Path) -> None:
    with start_http_server(tmp_path / "swarm.db", mode="optional") as server:
        first = create_invite(server, {"expires_in_seconds": 30})
        exp = iso_unix(first["invite"]["expires_at"])
        advance(server, exp - server.hub_unix - 1)
        enroll_ok(server, first["invite_token"], "early")
        second = create_invite(server, {"expires_in_seconds": 5})
        exp2 = iso_unix(second["invite"]["expires_at"])
        advance(server, exp2 - server.hub_unix)
        assert server.hub_unix == exp2
        assert_http_code(enroll(server, second["invite_token"], "late"), 403, INVITE_EXPIRED)


def test_a09_revoke_is_idempotent(tmp_path: Path) -> None:
    db = tmp_path / "swarm.db"
    with start_http_server(db, mode="optional") as server:
        created = create_invite(server)
        invite_id = created["invite"]["id"]
        assert_ok(
            http_request(
                server.base_url,
                "POST",
                f"/steer/invites/{invite_id}/revoke",
                token=server.token,
                json_body={"reason": "done"},
            )
        )
        listed = assert_ok(
            http_request(
                server.base_url,
                "GET",
                "/steer/invites",
                token=server.token,
                params={"include_inactive": "1"},
            )
        )
        assert listed["invites"][0]["status"] == "revoked"
        revoked_at = fetchall(db, "SELECT revoked_at FROM federation_invites")[0]["revoked_at"]
        assert revoked_at
        assert_ok(
            http_request(
                server.base_url,
                "POST",
                f"/steer/invites/{invite_id}/revoke",
                token=server.token,
                json_body={},
            )
        )
        assert fetchall(db, "SELECT revoked_at FROM federation_invites")[0]["revoked_at"] == revoked_at
        kinds = [row["kind"] for row in fed_events(db)]
        assert kinds.count("invite_revoked") == 1
        assert_http_code(
            enroll(server, created["invite_token"], "late"), 403, INVITE_REVOKED
        )
        missing = http_request(
            server.base_url,
            "POST",
            "/steer/invites/9999/revoke",
            token=server.token,
            json_body={},
        )
        assert_http_code(missing, 404, INVITE_INVALID)
        assert revoked_at


def test_a10_invalid_tokens_are_indistinguishable(tmp_path: Path) -> None:
    with start_http_server(tmp_path / "swarm.db", mode="optional") as server:
        well = fed_ref.invite_token(secrets.token_bytes(32))
        bad = "not-an-invite"
        first = enroll(server, well, "ghost")
        second = enroll(server, bad, "ghost")
        assert_http_code(first, 403, INVITE_INVALID)
        assert_http_code(second, 403, INVITE_INVALID)
        assert first.content == second.content


def test_a11_unbound_invite_rejects_existing_donor(tmp_path: Path) -> None:
    asyncio.run(_a11(tmp_path))


async def _a11(tmp_path: Path) -> None:
    db = tmp_path / "swarm.db"
    with start_http_server(db, mode="optional") as server:
        async with http_mcp_session(server.mcp_url) as session:
            await register_donor(session, "local-donor")
        token = create_invite(server)["invite_token"]
        response = enroll(server, token, "local-donor")
        assert_http_code(response, 409, DUPLICATE)
        assert fetchall(db, "SELECT uses FROM federation_invites")[0]["uses"] == 0


def test_a12_bound_reenroll_rotates_the_secret(tmp_path: Path) -> None:
    db = tmp_path / "swarm.db"
    with start_http_server(db, mode="optional") as server:
        first = enroll_ok(server, create_invite(server)["invite_token"], "donor-a")
        old = bytes.fromhex(first["donor_secret"])
        signed, headers, body = signed_request(
            server, "POST", "/mcp", secret=old, agent="donor-a", body=b"{}"
        )
        assert signed.status_code != 401, signed.text[:300]
        assert fetchall(db, "SELECT COUNT(*) AS n FROM federation_nonces")[0]["n"] >= 1
        assert_ok(
            http_request(
                server.base_url,
                "POST",
                "/steer/donor-revoke",
                token=server.token,
                json_body={"agent_id": "donor-a"},
            )
        )
        bound = create_invite(server, {"agent_id": "donor-a", "max_uses": 1})
        other = enroll(server, bound["invite_token"], "donor-b")
        assert_http_code(other, 403, INVITE_INVALID)
        again = enroll_ok(server, bound["invite_token"], "donor-a")
        assert again["secret_epoch"] == 2
        assert again["donor_secret"] != first["donor_secret"]
        new = bytes.fromhex(again["donor_secret"])
        fed = fetchall(db, "SELECT * FROM donor_federation WHERE agent_id=?", ("donor-a",))[0]
        assert fed["status"] == "active"
        assert fed["secret_epoch"] == 2
        kinds = [row["kind"] for row in fed_events(db)]
        assert "reenrolled" in kinds
        assert fetchall(
            db, "SELECT COUNT(*) AS n FROM federation_nonces WHERE agent_id=?", ("donor-a",)
        )[0]["n"] == 0
        stale, _, _ = signed_request(
            server, "POST", "/mcp", secret=old, agent="donor-a", body=b"{}"
        )
        assert_http_code(stale, 401, "SIGNATURE_INVALID")
        fresh, _, _ = signed_request(
            server, "POST", "/mcp", secret=new, agent="donor-a", body=b"{}"
        )
        assert fresh.status_code != 401, fresh.text[:300]
        assert headers and body


def test_a13_invite_template_sets_tier_and_quota(tmp_path: Path) -> None:
    db = tmp_path / "swarm.db"
    with start_http_server(db, mode="optional") as server:
        created = create_invite(
            server,
            {
                "initial_tier": "tier1",
                "capabilities": ["spec", "review"],
                "quota": {
                    "call_cap": 5,
                    "rate_per_min": 2,
                    "rate_burst": 4,
                    "rate_interval_s": 15,
                },
            },
        )
        invite_id = created["invite"]["id"]
        body = enroll_ok(
            server,
            created["invite_token"],
            "templated",
            ["review", "code"],
        )
        assert body["tier"] == "tier1"
        assert body["capabilities"] == ["review"]
        assert body["weight"] == TIER_WEIGHTS["tier1"]
        donor = fetchall(db, "SELECT * FROM donors WHERE agent_id=?", ("templated",))[0]
        assert donor["tier"] == "tier1"
        assert donor["tier_source"] == "steward"
        assert donor["call_cap"] == 5
        assert donor["rate_per_min"] == 2
        assert json.loads(donor["capabilities"]) == ["review"]
        pin = fetchall(db, "SELECT * FROM tier_pins WHERE agent_id=?", ("templated",))[0]
        assert pin["source"] == "steward"
        assert pin["source_ref"] == f"invite:{invite_id}"
        assert iso_unix(pin["expires_at"]) - server.hub_unix == 86400
        history = fetchall(db, "SELECT * FROM tier_history WHERE agent_id=?", ("templated",))
        assert any(row["reason"] == "invite_set" and row["source"] == "steward" for row in history)
        fed = fetchall(db, "SELECT * FROM donor_federation WHERE agent_id=?", ("templated",))[0]
        assert fed["rate_burst"] == 4
        assert fed["rate_interval_s"] == 15


def test_a14_mcp_enroll_parity_and_no_audit(tmp_path: Path) -> None:
    asyncio.run(_a14(tmp_path))


async def _a14(tmp_path: Path) -> None:
    with start_http_server(tmp_path / "off.db", mode="off") as server:
        async with http_mcp_session(server.mcp_url) as session:
            listed = await session.list_tools()
        assert "enroll_donor" not in {tool.name for tool in listed.tools}
    db = tmp_path / "on.db"
    with start_http_server(db, mode="optional") as server:
        audits_before = count_rows(db, "audit_log") if "audit_log" in table_names(db) else 0
        ledger_before = count_rows(db, "ledger") if "ledger" in table_names(db) else 0
        http_token = create_invite(server)["invite_token"]
        http_body = enroll_ok(server, http_token, "http-donor")
        mcp_token = create_invite(server)["invite_token"]
        async with http_mcp_session(server.mcp_url) as session:
            mcp_body = await call(
                session, "enroll_donor", invite_token=mcp_token, agent_id="mcp-donor"
            )
        assert set(mcp_body) == set(ENROLL_KEYS) == set(http_body)
        assert mcp_body["signing"] == http_body["signing"]
        assert mcp_body["secret_epoch"] == 1
        assert len(mcp_body["donor_secret"]) == 64
        assert count_rows(db, "audit_log") == audits_before
        assert count_rows(db, "ledger") == ledger_before
        enrolled = [row for row in fed_events(db) if row["kind"] == "enrolled"]
        assert len(enrolled) == 2
        payload = json.loads(enrolled[-1]["payload"])
        assert set(payload) == set(ENROLL_EVENT_KEYS)
