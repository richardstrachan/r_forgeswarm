"""v0.5 acceptance B: signed transport and replay protection (§4, §12)."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

import fed_ref
from contract import (
    AGENT_MISMATCH,
    GOLDEN,
    REPLAY_DETECTED,
    SIGNATURE_EXPIRED,
    SIGNATURE_INVALID,
    SIGNATURE_MALFORMED,
    SIGNATURE_REQUIRED,
    UNAUTHORIZED,
    V03_TOOLS,
    V04_TOOLS,
    V05_TOOLS,
)
from support import (
    CountingClient,
    advance,
    assert_code,
    assert_http_code,
    call,
    count_rows,
    create_invite,
    create_project,
    enroll_ok,
    fed_events,
    fetchall,
    http_mcp_session,
    invoke,
    plan_tasks,
    register_donor,
    replay,
    sign_headers,
    signed_request,
    signer_for,
    start_http_server,
)


def _body_code(response) -> str | None:
    try:
        body = response.json()
    except ValueError:
        return None
    if isinstance(body, dict):
        code = body.get("code")
        return code if isinstance(code, str) else None
    return None


def test_b01_golden_vectors_match_the_oracle() -> None:
    assert fed_ref.golden() == GOLDEN
    assert fed_ref.self_test() == []
    assert GOLDEN["master_hex"] == "87c45b2e6bf213766338f877064e521cc5376cd83891c235925fe271504c5c2d"
    assert GOLDEN["signature"].startswith("v1=")
    assert GOLDEN["rate"][3] == "1000:deny:10:0"
    assert GOLDEN["rate"][-1] == "1036:deny:4:0"


def test_b02_required_mode_rejects_unsigned_initialize(tmp_path: Path) -> None:
    asyncio.run(_b02(tmp_path))


async def _b02(tmp_path: Path) -> None:
    with start_http_server(tmp_path / "swarm.db", mode="required") as server:
        raw, _, _ = signed_request(
            server, "POST", "/mcp", secret=b"\x00" * 32, agent="missing", body=b"{}"
        )
        # Replace with a truly unsigned initialize below; the signed call above is not the assertion.
        del raw
        unsigned = __import__("httpx").post(server.mcp_url, content=b"{}", timeout=30)
        assert_http_code(unsigned, 401, SIGNATURE_REQUIRED)
        enrolled = enroll_ok(server, create_invite(server)["invite_token"], "donor-a")
        secret = bytes.fromhex(enrolled["donor_secret"])
        async with http_mcp_session(server.mcp_url, signer=signer_for(server, secret, "donor-a")) as session:
            listed = await session.list_tools()
        assert sorted(tool.name for tool in listed.tools) == sorted(V03_TOOLS + V04_TOOLS + V05_TOOLS)


def test_b03_signed_claim_records_one_nonce_per_request(tmp_path: Path) -> None:
    asyncio.run(_b03(tmp_path))


async def _b03(tmp_path: Path) -> None:
    db = tmp_path / "swarm.db"
    with start_http_server(db, mode="required") as server:
        async with http_mcp_session(
            server.mcp_url, headers={"Authorization": f"Bearer {server.token}"}
        ) as steward:
            project = await create_project(steward, "signed-claim")
            created = await plan_tasks(steward, project["id"], [{"title": "slice", "role": "implementer"}])
        enrolled = enroll_ok(server, create_invite(server)["invite_token"], "donor-a")
        secret = bytes.fromhex(enrolled["donor_secret"])
        client = CountingClient(timeout=30.0, auth=signer_for(server, secret, "donor-a"))
        async with client:
            async with http_mcp_session(server.mcp_url, client=client) as session:
                claimed = await call(
                    session, "claim_task", task_id=created[0]["id"], agent_id="donor-a"
                )
        assert claimed["claimed_by"] == "donor-a"
        assert count_rows(db, "federation_nonces") == client.calls
        assert client.calls >= 1


def test_b04_skew_boundaries(tmp_path: Path) -> None:
    with start_http_server(tmp_path / "wide.db", mode="required") as server:
        enrolled = enroll_ok(server, create_invite(server)["invite_token"], "donor-a")
        secret = bytes.fromhex(enrolled["donor_secret"])
        now = server.hub_unix
        for delta in (300, -300):
            response, _, _ = signed_request(
                server, "POST", "/mcp", secret=secret, agent="donor-a", body=b"{}", ts=now + delta
            )
            assert response.status_code != 401 or _body_code(response) != SIGNATURE_EXPIRED
        for delta in (301, -301):
            response, _, _ = signed_request(
                server, "POST", "/mcp", secret=secret, agent="donor-a", body=b"{}", ts=now + delta
            )
            assert_http_code(response, 401, SIGNATURE_EXPIRED)
    with start_http_server(
        tmp_path / "narrow.db",
        mode="required",
        extra_env={"FORGESWARM_FED_SKEW_SECONDS": "60"},
    ) as server:
        enrolled = enroll_ok(server, create_invite(server)["invite_token"], "donor-a")
        secret = bytes.fromhex(enrolled["donor_secret"])
        now = server.hub_unix
        response, _, _ = signed_request(
            server, "POST", "/mcp", secret=secret, agent="donor-a", body=b"{}", ts=now + 61
        )
        assert_http_code(response, 401, SIGNATURE_EXPIRED)
        response, _, _ = signed_request(
            server, "POST", "/mcp", secret=secret, agent="donor-a", body=b"{}", ts=now - 61
        )
        assert_http_code(response, 401, SIGNATURE_EXPIRED)


def test_b05_replay_is_rejected(tmp_path: Path) -> None:
    asyncio.run(_b05(tmp_path))


async def _b05(tmp_path: Path) -> None:
    db = tmp_path / "swarm.db"
    with start_http_server(db, mode="required") as server:
        async with http_mcp_session(
            server.mcp_url, headers={"Authorization": f"Bearer {server.token}"}
        ) as steward:
            project = await create_project(steward, "replay")
            created = await plan_tasks(steward, project["id"], [{"title": "once", "role": "any"}])
        enrolled = enroll_ok(server, create_invite(server)["invite_token"], "donor-a")
        secret = bytes.fromhex(enrolled["donor_secret"])
        body = json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": "claim_task",
                    "arguments": {"task_id": created[0]["id"], "agent_id": "donor-a"},
                },
            }
        ).encode()
        # A session is required for the tool to run; use the client, then replay its last POST.
        client = CountingClient(timeout=30.0, auth=signer_for(server, secret, "donor-a"))
        async with client:
            async with http_mcp_session(server.mcp_url, client=client) as session:
                await call(session, "claim_task", task_id=created[0]["id"], agent_id="donor-a")
            assert client.last is not None
            method, url, headers, sent = client.last
        before = fetchall(db, "SELECT status, claimed_by FROM tasks WHERE id=?", (created[0]["id"],))[0]
        path = url.split(server.base_url, 1)[-1]
        resent = replay(server, method, path, headers, sent)
        assert_http_code(resent, 401, REPLAY_DETECTED)
        after = fetchall(db, "SELECT status, claimed_by FROM tasks WHERE id=?", (created[0]["id"],))[0]
        assert after == before
        assert [row["kind"] for row in fed_events(db)].count("replay_rejected") == 1
        assert body  # the logical call body is covered by the captured request


def test_b06_tamper_each_canonical_field(tmp_path: Path) -> None:
    with start_http_server(tmp_path / "swarm.db", mode="required") as server:
        enrolled = enroll_ok(server, create_invite(server)["invite_token"], "donor-a")
        secret = bytes.fromhex(enrolled["donor_secret"])
        body = b'{"jsonrpc":"2.0","id":1,"method":"ping"}'
        response, headers, _ = signed_request(
            server, "POST", "/mcp", secret=secret, agent="donor-a", body=body
        )
        assert response.status_code != 401 or _body_code(response) != SIGNATURE_INVALID
        flipped = body[:-1] + (b" " if body[-1:] != b" " else b"x")
        tampered = replay(server, "POST", "/mcp", headers, flipped)
        assert_http_code(tampered, 401, SIGNATURE_INVALID)
        other_path = replay(server, "POST", "/mcp/extra", headers, body)
        assert_http_code(other_path, 401, SIGNATURE_INVALID)
        response, headers, _ = signed_request(
            server, "POST", "/mcp", secret=secret, agent="donor-a", body=body
        )
        queried = replay(server, "POST", "/mcp?x=1", headers, body)
        assert_http_code(queried, 401, SIGNATURE_INVALID)
        method = replay(server, "PUT", "/mcp", headers, body)
        assert_http_code(method, 401, SIGNATURE_INVALID)
        changed = dict(headers)
        changed["X-FS-Agent"] = "donor-b"
        agent = replay(server, "POST", "/mcp", changed, body)
        assert_http_code(agent, 401, SIGNATURE_INVALID)
        changed = dict(headers)
        changed["X-FS-Timestamp"] = str(server.hub_unix + 1)
        stamp = replay(server, "POST", "/mcp", changed, body)
        assert_http_code(stamp, 401, SIGNATURE_INVALID)
        changed = dict(headers)
        changed["X-FS-Nonce"] = "ff" * 16
        nonce = replay(server, "POST", "/mcp", changed, body)
        assert_http_code(nonce, 401, SIGNATURE_INVALID)


def test_b07_malformed_signatures(tmp_path: Path) -> None:
    with start_http_server(tmp_path / "swarm.db", mode="required") as server:
        enrolled = enroll_ok(server, create_invite(server)["invite_token"], "donor-a")
        secret = bytes.fromhex(enrolled["donor_secret"])
        body = b"{}"
        _, headers, _ = signed_request(
            server, "POST", "/mcp", secret=secret, agent="donor-a", body=body
        )
        cases = []
        upper = dict(headers)
        upper["X-FS-Signature"] = headers["X-FS-Signature"].upper()
        cases.append(upper)
        missing_prefix = dict(headers)
        missing_prefix["X-FS-Signature"] = headers["X-FS-Signature"].split("=", 1)[1]
        cases.append(missing_prefix)
        short_nonce = dict(headers)
        short_nonce["X-FS-Nonce"] = "ab" * 15 + "c"
        cases.append(short_nonce)
        leading = dict(headers)
        leading["X-FS-Timestamp"] = "0" + headers["X-FS-Timestamp"]
        cases.append(leading)
        spaced = dict(headers)
        spaced["X-FS-Agent"] = "donor a"
        cases.append(spaced)
        partial = {key: value for key, value in headers.items() if key != "X-FS-Nonce"}
        cases.append(partial)
        for bad in cases:
            response = replay(server, "POST", "/mcp", bad, body)
            assert_http_code(response, 400, SIGNATURE_MALFORMED)


def test_b08_unknown_and_local_match_bad_mac(tmp_path: Path) -> None:
    asyncio.run(_b08(tmp_path))


async def _b08(tmp_path: Path) -> None:
    with start_http_server(tmp_path / "swarm.db", mode="required") as server:
        async with http_mcp_session(
            server.mcp_url, headers={"Authorization": f"Bearer {server.token}"}
        ) as steward:
            await register_donor(steward, "local-donor")
        enrolled = enroll_ok(server, create_invite(server)["invite_token"], "donor-a")
        secret = bytes.fromhex(enrolled["donor_secret"])
        bad, headers, body = signed_request(
            server, "POST", "/mcp", secret=secret, agent="donor-a", body=b"{}"
        )
        headers = dict(headers)
        headers["X-FS-Signature"] = "v1=" + ("ab" * 32)
        bad = replay(server, "POST", "/mcp", headers, body)
        unknown, _, _ = signed_request(
            server, "POST", "/mcp", secret=secret, agent="donor-z", body=b"{}"
        )
        local_headers = sign_headers(server, secret, "POST", "/mcp", body, agent="local-donor")
        local = replay(server, "POST", "/mcp", local_headers, body)
        assert_http_code(bad, 401, SIGNATURE_INVALID)
        assert_http_code(unknown, 401, SIGNATURE_INVALID)
        assert_http_code(local, 401, SIGNATURE_INVALID)
        assert bad.content == unknown.content == local.content


def test_b09_agent_mismatch_and_empty_substitution(tmp_path: Path) -> None:
    asyncio.run(_b09(tmp_path))


async def _b09(tmp_path: Path) -> None:
    db = tmp_path / "swarm.db"
    with start_http_server(db, mode="optional") as server:
        async with http_mcp_session(server.mcp_url) as session:
            project = await create_project(session, "mismatch")
            created = await plan_tasks(session, project["id"], [{"title": "slice", "role": "any"}])
            await register_donor(session, "donor-b")
        enrolled = enroll_ok(server, create_invite(server)["invite_token"], "donor-a")
        secret = bytes.fromhex(enrolled["donor_secret"])
        async with http_mcp_session(server.mcp_url, signer=signer_for(server, secret, "donor-a")) as session:
            mismatched = await invoke(
                session, "claim_task", task_id=created[0]["id"], agent_id="donor-b"
            )
            assert_code(mismatched, AGENT_MISMATCH)
            saved = await call(
                session,
                "save_context",
                project_id=project["id"],
                key="note",
                content="hello",
                agent_id="",
            )
        assert saved["author"] == "donor-a"
        assert any(row["kind"] == "agent_mismatch" for row in fed_events(db))
        assert fetchall(db, "SELECT claimed_by FROM tasks")[0]["claimed_by"] in (None, "")


def test_b10_optional_unsigned_flow_stops_at_enrolled_ids(tmp_path: Path) -> None:
    asyncio.run(_b10(tmp_path))


async def _b10(tmp_path: Path) -> None:
    with start_http_server(tmp_path / "swarm.db", mode="optional") as server:
        async with http_mcp_session(server.mcp_url) as session:
            project = await create_project(session, "local")
            donor = await register_donor(session, "local-donor")
            created = await plan_tasks(session, project["id"], [{"title": "slice", "role": "any"}])
            claimed = await call(session, "claim_task", task_id=created[0]["id"], agent_id="local-donor")
            await call(
                session,
                "save_context",
                project_id=project["id"],
                key="k",
                content="v",
                agent_id="local-donor",
            )
            submission = await call(
                session,
                "submit_for_review",
                task_id=created[0]["id"],
                agent_id="local-donor",
                content="diff",
            )
            await call(session, "register_agent", agent_id="reviewer", role="reviewer")
            await call(
                session,
                "post_review",
                submission_id=submission["id"],
                agent_id="reviewer",
                verdict="request_changes",
                comments="more",
            )
        assert claimed["claimed_by"] == "local-donor"
        assert donor["agent_id"] == "local-donor"
        enrolled = enroll_ok(server, create_invite(server)["invite_token"], "donor-a")
        async with http_mcp_session(server.mcp_url) as session:
            blocked = await invoke(
                session, "claim_task", task_id=created[0]["id"], agent_id=enrolled["agent_id"]
            )
            assert_code(blocked, SIGNATURE_REQUIRED)


def test_b11_project_flag_requires_signatures(tmp_path: Path) -> None:
    asyncio.run(_b11(tmp_path))


async def _b11(tmp_path: Path) -> None:
    db = tmp_path / "swarm.db"
    with start_http_server(db, mode="optional") as server:
        async with http_mcp_session(server.mcp_url) as session:
            federated = await create_project(session, "fed")
            other = await create_project(session, "plain")
            await register_donor(session, "local-donor")
            fed_tasks = await plan_tasks(
                session, federated["id"], [{"title": "fed-slice", "role": "any"}]
            )
            other_tasks = await plan_tasks(
                session, other["id"], [{"title": "plain-slice", "role": "any"}]
            )
        flagged = __import__("support").assert_ok(
            __import__("support").steer_post(
                server.base_url,
                "/steer/federation",
                {"project_id": federated["id"], "federation_required": 1},
                server.token,
            )
        )
        assert flagged["ok"] is True
        async with http_mcp_session(server.mcp_url) as session:
            blocked = await invoke(
                session, "claim_task", task_id=fed_tasks[0]["id"], agent_id="local-donor"
            )
            assert_code(blocked, SIGNATURE_REQUIRED)
            listing = await call(session, "list_tasks", project_id=federated["id"])
            assert listing
            allowed = await call(
                session, "claim_task", task_id=other_tasks[0]["id"], agent_id="local-donor"
            )
        assert allowed["claimed_by"] == "local-donor"
        assert any(row["kind"] == "project_federation_set" for row in fed_events(db))


def test_b12_steward_bearer_is_a_full_principal(tmp_path: Path) -> None:
    asyncio.run(_b12(tmp_path))


def _dummy(name: str, schema: dict) -> object:
    kind = schema.get("type")
    if kind == "integer":
        return 1
    if kind == "boolean":
        return False
    if kind == "array":
        return []
    if kind == "object":
        return {}
    if name == "tasks":
        return [{"title": "t"}]
    if name in {"choice"}:
        return "yes"
    if name == "verdict":
        return "request_changes"
    if name == "initial_tier":
        return "tier0"
    if name == "mode":
        return "revoke"
    return "donor-a"


async def _b12(tmp_path: Path) -> None:
    import httpx

    with start_http_server(tmp_path / "swarm.db", mode="required") as server:
        wrong = httpx.post(
            server.mcp_url,
            content=b"{}",
            headers={"Authorization": "Bearer wrong"},
            timeout=30,
        )
        assert_http_code(wrong, 401, UNAUTHORIZED)
        mixed = httpx.post(
            server.mcp_url,
            content=b"{}",
            headers={"Authorization": f"Bearer {server.token}", "X-FS-Agent": "donor-a"},
            timeout=30,
        )
        assert_http_code(mixed, 400, SIGNATURE_MALFORMED)
        async with http_mcp_session(
            server.mcp_url, headers={"Authorization": f"Bearer {server.token}"}
        ) as session:
            listed = await session.list_tools()
            assert len(listed.tools) == 55
            for tool in listed.tools:
                schema = tool.inputSchema or {}
                props = schema.get("properties") or {}
                required = schema.get("required") or []
                kwargs = {name: _dummy(name, props.get(name) or {}) for name in required}
                result = await invoke(session, tool.name, **kwargs)
                assert result_code_not_unauthorized(result), tool.name


def result_code_not_unauthorized(result) -> bool:
    """Steward calls may succeed with a ``rejections`` counter named UNAUTHORIZED.

    Only a failed tool call whose error is that code is a gate denial.
    """
    if not result.isError:
        return True
    structured = result.structuredContent if isinstance(result.structuredContent, dict) else {}
    if structured.get("code") == UNAUTHORIZED:
        return False
    from support import tool_text

    text = tool_text(result).lstrip()
    return not text.startswith(f"{UNAUTHORIZED}:")


def test_b13_pruned_nonce_can_be_reused(tmp_path: Path) -> None:
    db = tmp_path / "swarm.db"
    with start_http_server(db, mode="required") as server:
        enrolled = enroll_ok(server, create_invite(server)["invite_token"], "donor-a")
        secret = bytes.fromhex(enrolled["donor_secret"])
        nonce = "ab" * 16
        first, _, _ = signed_request(
            server, "POST", "/mcp", secret=secret, agent="donor-a", body=b"{}", nonce=nonce
        )
        assert first.status_code != 401
        advance(server, 2 * 300 + 1)
        follow, _, _ = signed_request(
            server, "POST", "/mcp", secret=secret, agent="donor-a", body=b"{}"
        )
        assert follow.status_code != 401
        leftover = fetchall(db, "SELECT ts FROM federation_nonces")
        assert leftover
        assert all(row["ts"] >= server.hub_unix - 600 for row in leftover)
        reused, _, _ = signed_request(
            server,
            "POST",
            "/mcp",
            secret=secret,
            agent="donor-a",
            body=b"{}",
            nonce=nonce,
        )
        assert reused.status_code != 401, reused.text[:300]


def test_b14_empty_secret_is_enough_when_signed(tmp_path: Path) -> None:
    asyncio.run(_b14(tmp_path))


async def _b14(tmp_path: Path) -> None:
    with start_http_server(tmp_path / "swarm.db", mode="optional") as server:
        async with http_mcp_session(server.mcp_url) as session:
            project = await create_project(session, "votes")
        enrolled = enroll_ok(server, create_invite(server)["invite_token"], "donor-a")
        secret = bytes.fromhex(enrolled["donor_secret"])
        async with http_mcp_session(server.mcp_url, signer=signer_for(server, secret, "donor-a")) as session:
            proposal = await call(
                session,
                "create_proposal",
                project_id=project["id"],
                agent_id="donor-a",
                kind="note",
                payload={"text": "n"},
            )
            vote = await call(
                session,
                "cast_vote",
                proposal_id=proposal["id"],
                agent_id="donor-a",
                secret="",
                choice="yes",
            )
            opened = await call(
                session, "start_probe", agent_id="donor-a", secret="", role="implementer"
            )
            mismatched = await invoke(
                session,
                "cast_vote",
                proposal_id=proposal["id"],
                agent_id="donor-b",
                secret="",
                choice="no",
            )
        assert vote["ok"] is True or "choice" in vote or vote.get("vote")
        assert opened["probe_id"]
        assert_code(mismatched, AGENT_MISMATCH)
        async with http_mcp_session(server.mcp_url) as session:
            blocked = await invoke(
                session,
                "cast_vote",
                proposal_id=proposal["id"],
                agent_id="donor-a",
                secret=enrolled["donor_secret"],
                choice="no",
            )
            assert_code(blocked, SIGNATURE_REQUIRED)
