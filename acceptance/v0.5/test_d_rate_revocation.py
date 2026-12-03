"""v0.5 acceptance D: rate limits, revocation, quarantine, and the event log (§6, §12)."""

from __future__ import annotations

import asyncio
import json
import shutil
import sqlite3
import threading
from pathlib import Path

from contract import (
    AGENT_UNKNOWN,
    DONOR_NOT_FEDERATED,
    DONOR_QUARANTINED,
    DONOR_REVOKED,
    GOLDEN,
    RATE_LIMITED,
    REPLAY_DETECTED,
    REVOKE_RESPONSE_KEYS,
    UNAUTHORIZED,
    chain_head,
)
from support import (
    CountingClient,
    advance,
    assert_code,
    assert_http_code,
    assert_ok,
    audit_kinds,
    call,
    count_rows,
    create_invite,
    create_project,
    enroll,
    enroll_ok,
    fed_events,
    fetchall,
    http_mcp_session,
    http_request,
    invoke,
    ledger_logical,
    plan_tasks,
    register_donor,
    replay,
    signed_request,
    signer_for,
    start_http_server,
    steer_post,
    task_row,
)


def _set_rate(server, agent_id: str, burst, interval) -> None:
    assert_ok(
        steer_post(
            server.base_url,
            "/steer/donor-rate",
            {"agent_id": agent_id, "rate_burst": burst, "rate_interval_s": interval},
            server.token,
        )
    )


def _bucket_tokens(db: Path, agent_id: str) -> int:
    rows = fetchall(db, "SELECT tokens FROM federation_buckets WHERE bucket_key=?", (f"donor:{agent_id}",))
    assert rows, "missing donor bucket"
    return int(rows[0]["tokens"])


def test_d01_golden_rate_sequence(tmp_path: Path) -> None:
    db = tmp_path / "swarm.db"
    with start_http_server(db, mode="required") as server:
        enrolled = enroll_ok(server, create_invite(server)["invite_token"], "donor-a")
        secret = bytes.fromhex(enrolled["donor_secret"])
        _set_rate(server, "donor-a", 3, 10)
        origin = server.hub_unix
        deltas = [0, 0, 0, 0, 5, 10, 35, 35, 35, 36]
        for delta, item in zip(deltas, GOLDEN["rate"], strict=True):
            target = origin + delta
            if server.hub_unix != target:
                advance(server, target - server.hub_unix)
            response, _, _ = signed_request(
                server, "POST", "/mcp", secret=secret, agent="donor-a", body=b"{}"
            )
            _stamp, verdict, retry, tokens = item.split(":")
            if verdict == "deny":
                body = assert_http_code(response, 429, RATE_LIMITED)
                assert int(response.headers["Retry-After"]) == body["retry_after"] == int(retry)
            else:
                assert response.status_code != 429, response.text[:300]
            assert _bucket_tokens(db, "donor-a") == int(tokens)


def test_d02_defaults_env_and_clear(tmp_path: Path) -> None:
    db = tmp_path / "swarm.db"
    with start_http_server(db, mode="required") as server:
        enrolled = enroll_ok(server, create_invite(server)["invite_token"], "donor-a")
        secret = bytes.fromhex(enrolled["donor_secret"])
        for _ in range(60):
            response, _, _ = signed_request(
                server, "POST", "/mcp", secret=secret, agent="donor-a", body=b"{}"
            )
            assert response.status_code != 429
        denied, _, _ = signed_request(
            server, "POST", "/mcp", secret=secret, agent="donor-a", body=b"{}"
        )
        body = assert_http_code(denied, 429, RATE_LIMITED)
        assert body["retry_after"] == 1
    with start_http_server(
        tmp_path / "env.db",
        mode="required",
        extra_env={"FORGESWARM_FED_RATE_BURST": "2", "FORGESWARM_FED_RATE_INTERVAL_S": "5"},
    ) as server:
        enrolled = enroll_ok(server, create_invite(server)["invite_token"], "donor-a")
        secret = bytes.fromhex(enrolled["donor_secret"])
        for _ in range(2):
            response, _, _ = signed_request(
                server, "POST", "/mcp", secret=secret, agent="donor-a", body=b"{}"
            )
            assert response.status_code != 429
        denied, _, _ = signed_request(
            server, "POST", "/mcp", secret=secret, agent="donor-a", body=b"{}"
        )
        assert_http_code(denied, 429, RATE_LIMITED)
        assert_ok(
            steer_post(
                server.base_url,
                "/steer/donor-rate",
                {"agent_id": "donor-a", "rate_burst": 4, "rate_interval_s": 5},
                server.token,
            )
        )
        assert_ok(
            steer_post(
                server.base_url,
                "/steer/donor-rate",
                {"agent_id": "donor-a", "rate_burst": None, "rate_interval_s": None},
                server.token,
            )
        )
        advance(server, 10)
        allowed = 0
        for _ in range(3):
            response, _, _ = signed_request(
                server, "POST", "/mcp", secret=secret, agent="donor-a", body=b"{}"
            )
            if response.status_code != 429:
                allowed += 1
        assert allowed == 2


def test_d03_limited_call_does_not_run_and_steward_is_exempt(tmp_path: Path) -> None:
    asyncio.run(_d03(tmp_path))


async def _d03(tmp_path: Path) -> None:
    db = tmp_path / "swarm.db"
    with start_http_server(db, mode="optional") as server:
        async with http_mcp_session(server.mcp_url) as session:
            project = await create_project(session, "rate")
            created = await plan_tasks(
                session,
                project["id"],
                [{"title": "one", "role": "any"}, {"title": "two", "role": "any"}],
            )
        enrolled = enroll_ok(server, create_invite(server)["invite_token"], "donor-a")
        secret = bytes.fromhex(enrolled["donor_secret"])
        _set_rate(server, "donor-a", 1, 30)

        class Refill(CountingClient):
            def __init__(self) -> None:
                super().__init__(timeout=30.0, auth=signer_for(server, secret, "donor-a"))
                self.refill = True
                self.sent = 0

            async def send(self, request, *args, **kwargs):
                if self.sent and self.refill:
                    advance(server, 30)
                self.sent += 1
                return await super().send(request, *args, **kwargs)

        client = Refill()
        async with client:
            async with http_mcp_session(server.mcp_url, client=client) as session:
                await call(session, "claim_task", task_id=created[0]["id"], agent_id="donor-a")
                client.refill = False
                try:
                    await invoke(session, "claim_task", task_id=created[1]["id"], agent_id="donor-a")
                except AssertionError:
                    pass
        assert client.denied is not None, "rate-limited response was not captured"
        captured, limited = client.denied
        assert limited.status_code == 429
        retry_after = limited.headers["retry-after"]
        assert retry_after.isdigit()
        payload = limited.json()
        assert payload["code"] == RATE_LIMITED
        assert retry_after == str(payload["retry_after"])
        method, url, headers, body = captured
        resent = replay(server, method, url.split(server.base_url, 1)[-1], headers, body)
        assert_http_code(resent, 401, REPLAY_DETECTED)
        assert task_row(db, created[1]["id"])["status"] == "open"
        for _ in range(40):
            response = http_request(server.base_url, "GET", "/steer/invites", token=server.token)
            assert response.status_code == 200


def test_d04_rate_limited_event_fires_on_the_first_denial(tmp_path: Path) -> None:
    db = tmp_path / "swarm.db"
    with start_http_server(db, mode="required") as server:
        enrolled = enroll_ok(server, create_invite(server)["invite_token"], "donor-a")
        secret = bytes.fromhex(enrolled["donor_secret"])
        _set_rate(server, "donor-a", 1, 3600)
        ok, _, _ = signed_request(server, "POST", "/mcp", secret=secret, agent="donor-a", body=b"{}")
        assert ok.status_code != 429
        for _ in range(5):
            denied, _, _ = signed_request(
                server, "POST", "/mcp", secret=secret, agent="donor-a", body=b"{}"
            )
            assert_http_code(denied, 429, RATE_LIMITED)
        assert [row["kind"] for row in fed_events(db)].count("rate_limited") == 1
        advance(server, 3600)
        allowed, _, _ = signed_request(
            server, "POST", "/mcp", secret=secret, agent="donor-a", body=b"{}"
        )
        assert allowed.status_code != 429
        denied, _, _ = signed_request(
            server, "POST", "/mcp", secret=secret, agent="donor-a", body=b"{}"
        )
        assert_http_code(denied, 429, RATE_LIMITED)
        assert [row["kind"] for row in fed_events(db)].count("rate_limited") == 2


def test_d05_enroll_failures_share_one_bucket(tmp_path: Path) -> None:
    with start_http_server(tmp_path / "swarm.db", mode="optional") as server:
        token = create_invite(server)["invite_token"]
        enroll_ok(server, token, "ok-donor")
        for index in range(10):
            response = enroll(server, "not-a-token", f"bad-{index}")
            assert_http_code(response, 403, "INVITE_INVALID")
        blocked = enroll(server, "not-a-token", "bad-10")
        assert_http_code(blocked, 429, RATE_LIMITED)
        advance(server, 6)
        allowed = enroll(server, "not-a-token", "bad-11")
        assert_http_code(allowed, 403, "INVITE_INVALID")


def test_d06_revoke_releases_claims_and_probes(tmp_path: Path) -> None:
    asyncio.run(_d06(tmp_path))


async def _d06(tmp_path: Path) -> None:
    db = tmp_path / "swarm.db"
    with start_http_server(db, mode="optional") as server:
        async with http_mcp_session(server.mcp_url) as session:
            project = await create_project(session, "revoke")
            created = await plan_tasks(
                session,
                project["id"],
                [
                    {"title": "live", "role": "any"},
                    {"title": "busy", "role": "any"},
                    {"title": "review", "role": "any"},
                ],
            )
            await call(session, "register_agent", agent_id="reviewer", role="reviewer")
        enrolled = enroll_ok(server, create_invite(server)["invite_token"], "donor-a")
        secret = bytes.fromhex(enrolled["donor_secret"])
        async with http_mcp_session(server.mcp_url, signer=signer_for(server, secret, "donor-a")) as session:
            live = await call(session, "claim_task", task_id=created[0]["id"], agent_id="donor-a")
            busy = await call(session, "claim_task", task_id=created[1]["id"], agent_id="donor-a")
            await call(
                session,
                "update_task",
                task_id=created[1]["id"],
                agent_id="donor-a",
                status="in_progress",
                lease_token=busy["lease_token"],
            )
            review = await call(session, "claim_task", task_id=created[2]["id"], agent_id="donor-a")
            await call(
                session,
                "submit_for_review",
                task_id=created[2]["id"],
                agent_id="donor-a",
                content="diff",
                lease_token=review["lease_token"],
            )
            await call(session, "start_probe", agent_id="donor-a", secret="", role="implementer")
        before_iter = task_row(db, created[0]["id"])["lease_iteration"]
        audits = count_rows(db, "audit_log")
        ledger = count_rows(db, "ledger")
        roles = count_rows(db, "role_events")
        response = http_request(
            server.base_url,
            "POST",
            "/steer/donor-revoke",
            token=server.token,
            json_body={"agent_id": "donor-a", "reason": "bye"},
        )
        body = assert_ok(response)
        assert set(body) == set(REVOKE_RESPONSE_KEYS)
        assert body["status"] == "revoked"
        assert set(body["released_tasks"]) == {created[0]["id"], created[1]["id"]}
        assert body["expired_probes"]
        for task_id in (created[0]["id"], created[1]["id"]):
            row = task_row(db, task_id)
            assert row["status"] == "open"
            assert row["claimed_by"] is None
            assert row["lease_expires_at"] is None
        assert task_row(db, created[0]["id"])["lease_iteration"] == before_iter + 1
        assert task_row(db, created[2]["id"])["status"] == "in_review"
        probe = fetchall(db, "SELECT status FROM probes WHERE agent_id=?", ("donor-a",))[0]
        assert probe["status"] == "expired"
        assert count_rows(db, "audit_log") == audits
        assert count_rows(db, "ledger") == ledger
        assert count_rows(db, "role_events") == roles
        assert live["lease_token"]


def test_d07_revoked_signature_versus_bad_mac(tmp_path: Path) -> None:
    with start_http_server(tmp_path / "swarm.db", mode="required") as server:
        enrolled = enroll_ok(server, create_invite(server)["invite_token"], "donor-a")
        secret = bytes.fromhex(enrolled["donor_secret"])
        assert_ok(
            http_request(
                server.base_url,
                "POST",
                "/steer/donor-revoke",
                token=server.token,
                json_body={"agent_id": "donor-a"},
            )
        )
        good, _, _ = signed_request(
            server, "POST", "/mcp", secret=secret, agent="donor-a", body=b"{}"
        )
        assert_http_code(good, 403, DONOR_REVOKED)
        bad, _, _ = signed_request(
            server, "POST", "/mcp", secret=b"\x01" * 32, agent="donor-a", body=b"{}"
        )
        assert_http_code(bad, 401, "SIGNATURE_INVALID")


def test_d08_revoke_wins_against_in_flight_writers(tmp_path: Path) -> None:
    asyncio.run(_d08(tmp_path))


async def _d08(tmp_path: Path) -> None:
    db = tmp_path / "swarm.db"
    with start_http_server(db, mode="optional") as server:
        async with http_mcp_session(server.mcp_url) as session:
            project = await create_project(session, "race")
            created = await plan_tasks(session, project["id"], [{"title": "slice", "role": "any"}])
        enrolled = enroll_ok(server, create_invite(server)["invite_token"], "donor-a")
        secret = bytes.fromhex(enrolled["donor_secret"])
        async with http_mcp_session(server.mcp_url, signer=signer_for(server, secret, "donor-a")) as session:
            claimed = await call(session, "claim_task", task_id=created[0]["id"], agent_id="donor-a")
        token = claimed["lease_token"]
        stop = threading.Event()
        barrier = threading.Barrier(21)

        def writer(index: int) -> None:
            barrier.wait()
            for turn in range(12):
                if stop.is_set():
                    return
                if index % 2 == 0:
                    signed_request(
                        server,
                        "POST",
                        "/mcp",
                        secret=secret,
                        agent="donor-a",
                        body=json.dumps(
                            {
                                "jsonrpc": "2.0",
                                "id": index,
                                "method": "tools/call",
                                "params": {
                                    "name": "save_context",
                                    "arguments": {
                                        "project_id": project["id"],
                                        "key": f"k-{index}",
                                        "content": f"v-{turn}",
                                        "agent_id": "donor-a",
                                    },
                                },
                            }
                        ).encode(),
                    )
                else:
                    signed_request(
                        server,
                        "POST",
                        "/mcp",
                        secret=secret,
                        agent="donor-a",
                        body=json.dumps(
                            {
                                "jsonrpc": "2.0",
                                "id": index,
                                "method": "tools/call",
                                "params": {
                                    "name": "update_task",
                                    "arguments": {
                                        "task_id": created[0]["id"],
                                        "agent_id": "donor-a",
                                        "notes": f"n-{turn}",
                                        "lease_token": token,
                                    },
                                },
                            }
                        ).encode(),
                    )

        threads = [threading.Thread(target=writer, args=(index,)) for index in range(20)]
        for thread in threads:
            thread.start()
        barrier.wait()
        assert_ok(
            http_request(
                server.base_url,
                "POST",
                "/steer/donor-revoke",
                token=server.token,
                json_body={"agent_id": "donor-a"},
            )
        )
        stop.set()
        for thread in threads:
            thread.join(timeout=30)
            assert not thread.is_alive()
        revoke_at = [
            row["created_at"] for row in fed_events(db) if row["kind"] == "donor_revoked"
        ][0]
        assert task_row(db, created[0]["id"])["claimed_by"] in (None, "")
        contexts = fetchall(db, "SELECT author, updated_at FROM context")
        assert all(row["updated_at"] <= revoke_at for row in contexts if row["author"] == "donor-a")
        submissions = fetchall(db, "SELECT submitted_by, created_at FROM submissions")
        assert all(
            row["created_at"] <= revoke_at for row in submissions if row["submitted_by"] == "donor-a"
        )


def test_d09_quarantine_restores_and_revoke_is_terminal(tmp_path: Path) -> None:
    asyncio.run(_d09(tmp_path))


async def _d09(tmp_path: Path) -> None:
    db = tmp_path / "swarm.db"
    with start_http_server(db, mode="optional") as server:
        async with http_mcp_session(server.mcp_url) as session:
            project = await create_project(session, "quar")
            created = await plan_tasks(session, project["id"], [{"title": "slice", "role": "any"}])
        enrolled = enroll_ok(server, create_invite(server)["invite_token"], "donor-a")
        secret = bytes.fromhex(enrolled["donor_secret"])
        async with http_mcp_session(server.mcp_url, signer=signer_for(server, secret, "donor-a")) as session:
            await call(session, "claim_task", task_id=created[0]["id"], agent_id="donor-a")
        assert_ok(
            http_request(
                server.base_url,
                "POST",
                "/steer/donor-revoke",
                token=server.token,
                json_body={"agent_id": "donor-a", "mode": "quarantine"},
            )
        )
        assert task_row(db, created[0]["id"])["claimed_by"] is None
        async with http_mcp_session(server.mcp_url, signer=signer_for(server, secret, "donor-a")) as session:
            listing = await call(session, "list_projects")
            blocked = await invoke(
                session, "claim_task", task_id=created[0]["id"], agent_id="donor-a"
            )
        assert listing
        assert_code(blocked, DONOR_QUARANTINED)
        assert_ok(
            http_request(
                server.base_url,
                "POST",
                "/steer/donor-restore",
                token=server.token,
                json_body={"agent_id": "donor-a"},
            )
        )
        async with http_mcp_session(server.mcp_url, signer=signer_for(server, secret, "donor-a")) as session:
            restored = await call(session, "claim_task", task_id=created[0]["id"], agent_id="donor-a")
        assert restored["claimed_by"] == "donor-a"
        assert_ok(
            http_request(
                server.base_url,
                "POST",
                "/steer/donor-revoke",
                token=server.token,
                json_body={"agent_id": "donor-a"},
            )
        )
        denied = http_request(
            server.base_url,
            "POST",
            "/steer/donor-restore",
            token=server.token,
            json_body={"agent_id": "donor-a"},
        )
        assert_http_code(denied, 409, DONOR_REVOKED)


def test_d10_revoke_routes_distinguish_unknown_donors(tmp_path: Path) -> None:
    asyncio.run(_d10(tmp_path))


async def _d10(tmp_path: Path) -> None:
    with start_http_server(tmp_path / "swarm.db", mode="optional") as server:
        async with http_mcp_session(server.mcp_url) as session:
            await register_donor(session, "local-only")
        for path in ("/steer/donor-revoke", "/steer/donor-restore", "/steer/donor-rate"):
            body = {"agent_id": "local-only"}
            if path.endswith("rate"):
                body["rate_burst"] = 3
            response = http_request(server.base_url, "POST", path, token=server.token, json_body=body)
            assert_http_code(response, 404, DONOR_NOT_FEDERATED)
        missing = http_request(
            server.base_url,
            "POST",
            "/steer/donor-revoke",
            token=server.token,
            json_body={"agent_id": "nobody"},
        )
        assert_http_code(missing, 404, AGENT_UNKNOWN)
        enroll_ok(server, create_invite(server)["invite_token"], "donor-a")
        assert_ok(
            http_request(
                server.base_url,
                "POST",
                "/steer/donor-revoke",
                token=server.token,
                json_body={"agent_id": "donor-a"},
            )
        )
        again = http_request(
            server.base_url,
            "POST",
            "/steer/donor-revoke",
            token=server.token,
            json_body={"agent_id": "donor-a"},
        )
        assert_http_code(again, 409, DONOR_REVOKED)


def test_d11_scripted_event_chain(tmp_path: Path) -> None:
    asyncio.run(_d11(tmp_path))


async def _d11(tmp_path: Path) -> None:
    db = tmp_path / "swarm.db"
    with start_http_server(db, mode="optional") as server:
        async with http_mcp_session(server.mcp_url) as session:
            project = await create_project(session, "chain")
            created = await plan_tasks(session, project["id"], [{"title": "slice", "role": "any"}])
        invite = create_invite(server)
        enrolled = enroll_ok(server, invite["invite_token"], "donor-a")
        secret = bytes.fromhex(enrolled["donor_secret"])
        assert_ok(
            steer_post(
                server.base_url,
                "/steer/federation",
                {"project_id": project["id"], "federation_required": 1},
                server.token,
            )
        )
        _set_rate(server, "donor-a", 30, 1)
        for index in range(10):
            assert_http_code(enroll(server, "not-a-token", f"nope-{index}"), 403, "INVITE_INVALID")
        assert_http_code(enroll(server, "not-a-token", "nope-10"), 429, RATE_LIMITED)
        first, headers, body = signed_request(
            server, "POST", "/mcp", secret=secret, agent="donor-a", body=b"{}"
        )
        assert first.status_code != 401
        assert_http_code(replay(server, "POST", "/mcp", headers, body), 401, REPLAY_DETECTED)
        async with http_mcp_session(server.mcp_url, signer=signer_for(server, secret, "donor-a")) as session:
            claimed = await call(session, "claim_task", task_id=created[0]["id"], agent_id="donor-a")
            missing = await invoke(
                session,
                "submit_for_review",
                task_id=created[0]["id"],
                agent_id="donor-a",
                content="diff",
                lease_token="",
            )
            assert_code(missing, "LEASE_REQUIRED")
            mismatched = await invoke(
                session, "claim_task", task_id=created[0]["id"], agent_id="donor-b"
            )
            assert_code(mismatched, "AGENT_MISMATCH")
        assert_ok(
            http_request(
                server.base_url,
                "POST",
                "/steer/donor-revoke",
                token=server.token,
                json_body={"agent_id": "donor-a", "mode": "quarantine"},
            )
        )
        assert_ok(
            http_request(
                server.base_url,
                "POST",
                "/steer/donor-restore",
                token=server.token,
                json_body={"agent_id": "donor-a"},
            )
        )
        assert_ok(
            http_request(
                server.base_url,
                "POST",
                "/steer/donor-revoke",
                token=server.token,
                json_body={"agent_id": "donor-a"},
            )
        )
        assert_ok(
            http_request(
                server.base_url,
                "POST",
                f"/steer/invites/{invite['invite']['id']}/revoke",
                token=server.token,
                json_body={},
            )
        )
        kinds = [row["kind"] for row in fed_events(db)]
        assert kinds == [
            "invite_created",
            "enrolled",
            "project_federation_set",
            "donor_rate_set",
            "rate_limited",
            "replay_rejected",
            "lease_rejected",
            "agent_mismatch",
            "donor_quarantined",
            "donor_restored",
            "donor_revoked",
            "invite_revoked",
        ]
        verified = assert_ok(
            http_request(server.base_url, "GET", "/steer/federation/verify", token=server.token)
        )
        assert verified["valid"] is True
        assert verified["head"] == chain_head(fed_events(db))
        assert verified["count"] == 12
        open_events = http_request(server.base_url, "GET", "/steer/federation/events")
        assert_http_code(open_events, 401, UNAUTHORIZED)
        assert claimed["lease_token"]


def test_d12_event_log_is_immutable_and_detects_tampering(tmp_path: Path) -> None:
    db = tmp_path / "swarm.db"
    with start_http_server(db, mode="optional") as server:
        create_invite(server)
        enroll_ok(server, create_invite(server)["invite_token"], "donor-a")
    copied = tmp_path / "copy.db"
    shutil.copy(db, copied)
    conn = sqlite3.connect(db)
    try:
        with conn:
            try:
                conn.execute("UPDATE federation_events SET payload='{}' WHERE seq=1")
                raise AssertionError("update must abort")
            except sqlite3.Error as exc:
                assert "immutable" in str(exc).lower()
        with conn:
            try:
                conn.execute("DELETE FROM federation_events WHERE seq=1")
                raise AssertionError("delete must abort")
            except sqlite3.Error as exc:
                assert "immutable" in str(exc).lower()
    finally:
        conn.close()
    copy = sqlite3.connect(copied)
    try:
        copy.execute("DROP TRIGGER IF EXISTS federation_events_no_update")
        copy.execute("DROP TRIGGER IF EXISTS federation_events_no_delete")
        copy.execute("UPDATE federation_events SET payload='{}' WHERE seq=2")
        copy.commit()
    finally:
        copy.close()
    with start_http_server(copied, mode="optional", master=b"\x22" * 32) as server:
        # The copied hub may not share the original key; verify reads rows only.
        body = assert_ok(
            http_request(server.base_url, "GET", "/steer/federation/verify", token=server.token)
        )
    assert body["valid"] is False
    assert body["first_bad_seq"] == 2


def test_d13_federation_ops_do_not_touch_audit_or_ledger(tmp_path: Path) -> None:
    asyncio.run(_d13(tmp_path))


async def _flow(db: Path, *, federate: bool) -> tuple[list[str], list[tuple]]:
    with start_http_server(db, mode="optional") as server:
        async with http_mcp_session(server.mcp_url) as session:
            project = await create_project(session, "same")
            donor = await register_donor(session, "local-donor")
            proposal = await call(
                session,
                "create_proposal",
                project_id=project["id"],
                agent_id="local-donor",
                kind="note",
                payload={"text": "n"},
            )
            if federate:
                create_invite(server)
                enroll_ok(server, create_invite(server)["invite_token"], "fed-donor")
            if federate:
                assert_ok(
                    steer_post(
                        server.base_url,
                        "/steer/federation",
                        {"project_id": project["id"], "federation_required": 0},
                        server.token,
                    )
                )
            await call(
                session,
                "cast_vote",
                proposal_id=proposal["id"],
                agent_id="local-donor",
                secret=donor["secret"],
                choice="yes",
            )
            await call(
                session,
                "artifact_put",
                project_id=project["id"],
                name="a.txt",
                content_b64="YQ==",
                agent_id="local-donor",
            )
        return audit_kinds(db), ledger_logical(db)


async def _d13(tmp_path: Path) -> None:
    plain = await _flow(tmp_path / "plain.db", federate=False)
    mixed = await _flow(tmp_path / "mixed.db", federate=True)
    assert plain == mixed


def test_d14_event_payloads_hold_no_secrets(tmp_path: Path) -> None:
    db = tmp_path / "swarm.db"
    with start_http_server(db, mode="optional") as server:
        invite = create_invite(server)
        enrolled = enroll_ok(server, invite["invite_token"], "donor-a")
        _set_rate(server, "donor-a", 4, 2)
        blob = "\n".join(row["payload"] for row in fed_events(db))
        banned = [
            invite["invite_token"],
            enrolled["donor_secret"],
            server.token,
            server.master.hex(),
        ]
        digest = fetchall(db, "SELECT token_digest FROM federation_invites")[0]["token_digest"]
        secret_enc = fetchall(db, "SELECT secret_enc FROM donor_federation")[0]["secret_enc"]
        banned.extend([digest, secret_enc])
        for secret in banned:
            assert secret not in blob
