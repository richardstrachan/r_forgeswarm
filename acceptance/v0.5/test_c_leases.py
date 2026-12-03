"""v0.5 acceptance C: signed task leases (§5, §12)."""

from __future__ import annotations

import asyncio
from pathlib import Path

import fed_ref
from contract import (
    LEASE_EXPIRED,
    LEASE_INVALID,
    LEASE_MISMATCH,
    LEASE_RE_TEXT,
    LEASE_REQUIRED,
    LEASE_SUPERSEDED,
    AGENT_MISMATCH,
)
from support import (
    advance,
    assert_code,
    assert_ok,
    call,
    calibrate,
    create_invite,
    create_project,
    decode_lease,
    enroll_ok,
    fetchall,
    http_mcp_session,
    http_request,
    invoke,
    iso_unix,
    plan_tasks,
    register_donor,
    signer_for,
    start_http_server,
    steer_post,
    task_row,
)
import re

_LEASE_RE = re.compile(LEASE_RE_TEXT)


def _check(server, token: str, project_id: int, task_id: int, agent: str, db) -> dict:
    row = task_row(db, task_id)
    payload = decode_lease(token)
    assert set(payload) == {"v", "p", "t", "a", "i", "exp", "jti"}
    assert payload["i"] == row["lease_iteration"]
    assert payload["exp"] == iso_unix(row["lease_expires_at"])
    assert payload["jti"] == row["lease_jti"]
    assert payload["p"] == project_id and payload["t"] == task_id and payload["a"] == agent
    assert fed_ref.verify_lease(
        server.master,
        token,
        project_id=project_id,
        task_id=task_id,
        identity=agent,
        row_iteration=row["lease_iteration"],
        row_jti=row["lease_jti"],
        now=server.hub_unix,
    ) == "OK"
    return payload


async def _federated(tmp_path: Path, goal: str = "leases"):
    db = tmp_path / "swarm.db"
    server_cm = start_http_server(db, mode="optional")
    server = server_cm.__enter__()
    try:
        async with http_mcp_session(server.mcp_url) as session:
            project = await create_project(session, goal)
            await register_donor(session, "reviewer-local")
            await call(session, "register_agent", agent_id="reviewer", role="reviewer")
        assert_ok(
            steer_post(
                server.base_url,
                "/steer/federation",
                {"project_id": project["id"], "federation_required": 1},
                server.token,
            )
        )
        enrolled = enroll_ok(server, create_invite(server)["invite_token"], "donor-a")
        return server_cm, server, db, project, enrolled
    except Exception:
        server_cm.__exit__(None, None, None)
        raise


def test_c01_claim_returns_a_verifiable_lease(tmp_path: Path) -> None:
    asyncio.run(_c01(tmp_path))


async def _c01(tmp_path: Path) -> None:
    server_cm, server, db, project, enrolled = await _federated(tmp_path)
    try:
        secret = bytes.fromhex(enrolled["donor_secret"])
        async with http_mcp_session(
            server.mcp_url, headers={"Authorization": f"Bearer {server.token}"}
        ) as steward:
            created = await plan_tasks(
                steward, project["id"], [{"title": "slice", "role": "any"}]
            )
        async with http_mcp_session(server.mcp_url, signer=signer_for(server, secret, "donor-a")) as session:
            claimed = await call(session, "claim_task", task_id=created[0]["id"], agent_id="donor-a")
        token = claimed["lease_token"]
        assert _LEASE_RE.fullmatch(token)
        _check(server, token, project["id"], created[0]["id"], "donor-a", db)
    finally:
        server_cm.__exit__(None, None, None)


def test_c02_claim_next_returns_a_lease(tmp_path: Path) -> None:
    asyncio.run(_c02(tmp_path))


async def _c02(tmp_path: Path) -> None:
    server_cm, server, db, project, enrolled = await _federated(tmp_path, "dispatch")
    try:
        secret = bytes.fromhex(enrolled["donor_secret"])
        async with http_mcp_session(
            server.mcp_url, headers={"Authorization": f"Bearer {server.token}"}
        ) as steward:
            await plan_tasks(
                steward, project["id"], [{"title": "impl", "role": "implementer", "priority": 1}]
            )
        async with http_mcp_session(server.mcp_url, signer=signer_for(server, secret, "donor-a")) as session:
            await calibrate(session, "donor-a", "")
            claimed = await call(
                session, "claim_next_task", agent_id="donor-a", project_id=project["id"]
            )
        token = claimed["lease_token"]
        task = claimed["task"]
        assert _LEASE_RE.fullmatch(token)
        _check(server, token, project["id"], task["id"], "donor-a", db)
    finally:
        server_cm.__exit__(None, None, None)


def test_c03_submit_requires_a_valid_lease(tmp_path: Path) -> None:
    asyncio.run(_c03(tmp_path))


async def _c03(tmp_path: Path) -> None:
    server_cm, server, _db, project, enrolled = await _federated(tmp_path)
    try:
        secret = bytes.fromhex(enrolled["donor_secret"])
        async with http_mcp_session(
            server.mcp_url, headers={"Authorization": f"Bearer {server.token}"}
        ) as steward:
            created = await plan_tasks(steward, project["id"], [{"title": "slice", "role": "any"}])
        task_id = created[0]["id"]
        async with http_mcp_session(server.mcp_url, signer=signer_for(server, secret, "donor-a")) as session:
            claimed = await call(session, "claim_task", task_id=task_id, agent_id="donor-a")
            missing = await invoke(
                session, "submit_for_review", task_id=task_id, agent_id="donor-a", content="diff", lease_token=""
            )
            assert_code(missing, LEASE_REQUIRED)
            garbage = await invoke(
                session,
                "submit_for_review",
                task_id=task_id,
                agent_id="donor-a",
                content="diff",
                lease_token="not-a-lease",
            )
            assert_code(garbage, LEASE_INVALID)
            submitted = await call(
                session,
                "submit_for_review",
                task_id=task_id,
                agent_id="donor-a",
                content="diff",
                lease_token=claimed["lease_token"],
            )
        assert submitted["status"] == "in_review" or submitted.get("task", {}).get("status") == "in_review"
    finally:
        server_cm.__exit__(None, None, None)


def test_c04_renewal_supersedes_the_previous_token(tmp_path: Path) -> None:
    asyncio.run(_c04(tmp_path))


async def _c04(tmp_path: Path) -> None:
    server_cm, server, _db, project, enrolled = await _federated(tmp_path)
    try:
        secret = bytes.fromhex(enrolled["donor_secret"])
        async with http_mcp_session(
            server.mcp_url, headers={"Authorization": f"Bearer {server.token}"}
        ) as steward:
            created = await plan_tasks(steward, project["id"], [{"title": "slice", "role": "any"}])
        task_id = created[0]["id"]
        async with http_mcp_session(server.mcp_url, signer=signer_for(server, secret, "donor-a")) as session:
            claimed = await call(session, "claim_task", task_id=task_id, agent_id="donor-a")
            old = claimed["lease_token"]
            renewed = await call(
                session,
                "update_task",
                task_id=task_id,
                agent_id="donor-a",
                notes="working",
                lease_token=old,
            )
            new = renewed["lease_token"]
            assert decode_lease(new)["jti"] != decode_lease(old)["jti"]
            assert decode_lease(new)["i"] == decode_lease(old)["i"]
            assert decode_lease(new)["exp"] != decode_lease(old)["exp"]
            blocked = await invoke(
                session,
                "submit_for_review",
                task_id=task_id,
                agent_id="donor-a",
                content="diff",
                lease_token=old,
            )
            assert_code(blocked, LEASE_SUPERSEDED)
    finally:
        server_cm.__exit__(None, None, None)


def test_c05_expiry_is_inclusive(tmp_path: Path) -> None:
    asyncio.run(_c05(tmp_path))


async def _c05(tmp_path: Path) -> None:
    server_cm, server, _db, project, enrolled = await _federated(tmp_path)
    try:
        secret = bytes.fromhex(enrolled["donor_secret"])
        async with http_mcp_session(
            server.mcp_url, headers={"Authorization": f"Bearer {server.token}"}
        ) as steward:
            created = await plan_tasks(steward, project["id"], [{"title": "slice", "role": "any"}])
        task_id = created[0]["id"]
        async with http_mcp_session(server.mcp_url, signer=signer_for(server, secret, "donor-a")) as session:
            claimed = await call(
                session, "claim_task", task_id=task_id, agent_id="donor-a", lease_seconds=120
            )
            token = claimed["lease_token"]
            exp = decode_lease(token)["exp"]
            advance(server, exp - server.hub_unix)
            assert server.hub_unix == exp
            blocked = await invoke(
                session,
                "update_task",
                task_id=task_id,
                agent_id="donor-a",
                lease_token=token,
            )
            assert_code(blocked, LEASE_EXPIRED)
    finally:
        server_cm.__exit__(None, None, None)


def test_c06_iteration_deltas(tmp_path: Path) -> None:
    asyncio.run(_c06(tmp_path))


async def _c06(tmp_path: Path) -> None:
    server_cm, server, db, project, enrolled = await _federated(tmp_path)
    try:
        secret = bytes.fromhex(enrolled["donor_secret"])
        async with http_mcp_session(
            server.mcp_url, headers={"Authorization": f"Bearer {server.token}"}
        ) as steward:
            created = await plan_tasks(
                steward,
                project["id"],
                [{"title": "cycle", "role": "any"}, {"title": "revoke-me", "role": "any"}],
            )
            await call(steward, "register_agent", agent_id="reviewer", role="reviewer")
        task_id = created[0]["id"]
        other_id = created[1]["id"]
        assert task_row(db, task_id)["lease_iteration"] == 0
        async with http_mcp_session(server.mcp_url, signer=signer_for(server, secret, "donor-a")) as session:
            claimed = await call(
                session, "claim_task", task_id=task_id, agent_id="donor-a", lease_seconds=30
            )
            assert task_row(db, task_id)["lease_iteration"] == 1
            assert task_row(db, task_id)["lease_jti"] == decode_lease(claimed["lease_token"])["jti"]
            moved = await call(
                session,
                "update_task",
                task_id=task_id,
                agent_id="donor-a",
                status="in_progress",
                lease_token=claimed["lease_token"],
            )
            assert task_row(db, task_id)["lease_iteration"] == 1
            back = await call(
                session,
                "update_task",
                task_id=task_id,
                agent_id="donor-a",
                status="claimed",
                lease_token=moved["lease_token"],
            )
            assert task_row(db, task_id)["lease_iteration"] == 1
            exp = iso_unix(task_row(db, task_id)["lease_expires_at"])
            advance(server, exp - server.hub_unix + 1)
            await call(session, "list_tasks", project_id=project["id"])
            released = task_row(db, task_id)
            assert released["status"] == "open"
            assert released["lease_iteration"] == 2
            assert released["lease_jti"] is None
            reclaimed = await call(session, "claim_task", task_id=task_id, agent_id="donor-a")
            assert task_row(db, task_id)["lease_iteration"] == 3
            submitted = await call(
                session,
                "submit_for_review",
                task_id=task_id,
                agent_id="donor-a",
                content="diff",
                lease_token=reclaimed["lease_token"],
            )
            assert task_row(db, task_id)["lease_iteration"] == 4
            assert task_row(db, task_id)["lease_jti"] is None
            submission_id = submitted["id"] if "id" in submitted else submitted["submission"]["id"]
        async with http_mcp_session(
            server.mcp_url, headers={"Authorization": f"Bearer {server.token}"}
        ) as steward:
            await call(
                steward,
                "post_review",
                submission_id=submission_id,
                agent_id="reviewer",
                verdict="request_changes",
                comments="again",
            )
        assert task_row(db, task_id)["lease_iteration"] == 5
        assert task_row(db, task_id)["lease_jti"] is None
        assert task_row(db, task_id)["claimed_by"] == "donor-a"
        async with http_mcp_session(server.mcp_url, signer=signer_for(server, secret, "donor-a")) as session:
            for index in range(3):
                await call(
                    session,
                    "save_context",
                    project_id=project["id"],
                    key=f"fail-{index}",
                    content=f"approach {index}",
                    tags=["failed-approach"],
                    task_id=task_id,
                    agent_id="donor-a",
                )
            await call(session, "list_tasks", project_id=project["id"])
            before_reopen = task_row(db, task_id)["lease_iteration"]
        assert_ok(
            http_request(
                server.base_url,
                "POST",
                "/steer/reopen-slice",
                token=server.token,
                json_body={"project_id": project["id"], "task_id": task_id},
            )
        )
        assert task_row(db, task_id)["lease_iteration"] == before_reopen + 1
        assert task_row(db, task_id)["lease_jti"] is None
        async with http_mcp_session(server.mcp_url, signer=signer_for(server, secret, "donor-a")) as session:
            await call(session, "claim_task", task_id=other_id, agent_id="donor-a")
        before_revoke = task_row(db, other_id)["lease_iteration"]
        assert_ok(
            http_request(
                server.base_url,
                "POST",
                "/steer/donor-revoke",
                token=server.token,
                json_body={"agent_id": "donor-a"},
            )
        )
        released = task_row(db, other_id)
        assert released["status"] == "open"
        assert released["claimed_by"] is None
        assert released["lease_iteration"] == before_revoke + 1
        assert released["lease_jti"] is None
        assert back["lease_token"]
    finally:
        server_cm.__exit__(None, None, None)


def test_c07_get_lease_rotates_and_reopen_supersedes(tmp_path: Path) -> None:
    asyncio.run(_c07(tmp_path))


async def _c07(tmp_path: Path) -> None:
    server_cm, server, db, project, enrolled = await _federated(tmp_path)
    try:
        secret = bytes.fromhex(enrolled["donor_secret"])
        other = enroll_ok(server, create_invite(server, {"agent_id": "donor-b"})["invite_token"], "donor-b")
        async with http_mcp_session(
            server.mcp_url, headers={"Authorization": f"Bearer {server.token}"}
        ) as steward:
            created = await plan_tasks(steward, project["id"], [{"title": "slice", "role": "any"}])
        task_id = created[0]["id"]
        async with http_mcp_session(server.mcp_url, signer=signer_for(server, secret, "donor-a")) as session:
            claimed = await call(session, "claim_task", task_id=task_id, agent_id="donor-a")
            first = claimed["lease_token"]
            second = await call(session, "get_lease", task_id=task_id, agent_id="donor-a")
            assert second["lease_token"] != first
            stale = await invoke(
                session,
                "update_task",
                task_id=task_id,
                agent_id="donor-a",
                lease_token=first,
            )
            assert_code(stale, LEASE_SUPERSEDED)
            for index in range(3):
                await call(
                    session,
                    "save_context",
                    project_id=project["id"],
                    key=f"bad-{index}",
                    content=f"bad {index}",
                    tags=["failed-approach"],
                    task_id=task_id,
                    agent_id="donor-a",
                )
            await call(session, "list_tasks", project_id=project["id"])
        assert_ok(
            http_request(
                server.base_url,
                "POST",
                "/steer/reopen-slice",
                token=server.token,
                json_body={"project_id": project["id"], "task_id": task_id},
            )
        )
        bsecret = bytes.fromhex(other["donor_secret"])
        async with http_mcp_session(server.mcp_url, signer=signer_for(server, bsecret, "donor-b")) as session:
            await call(session, "claim_task", task_id=task_id, agent_id="donor-b")
        async with http_mcp_session(server.mcp_url, signer=signer_for(server, secret, "donor-a")) as session:
            blocked = await invoke(
                session,
                "update_task",
                task_id=task_id,
                agent_id="donor-a",
                lease_token=second["lease_token"],
            )
            assert_code(blocked, LEASE_SUPERSEDED)
        assert task_row(db, task_id)["claimed_by"] == "donor-b"
    finally:
        server_cm.__exit__(None, None, None)


def test_c08_cross_donor_lease_is_a_mismatch(tmp_path: Path) -> None:
    asyncio.run(_c08(tmp_path))


async def _c08(tmp_path: Path) -> None:
    server_cm, server, _db, project, enrolled = await _federated(tmp_path)
    try:
        secret = bytes.fromhex(enrolled["donor_secret"])
        other = enroll_ok(server, create_invite(server)["invite_token"], "donor-b")
        async with http_mcp_session(
            server.mcp_url, headers={"Authorization": f"Bearer {server.token}"}
        ) as steward:
            created = await plan_tasks(steward, project["id"], [{"title": "slice", "role": "any"}])
        task_id = created[0]["id"]
        async with http_mcp_session(server.mcp_url, signer=signer_for(server, secret, "donor-a")) as session:
            claimed = await call(session, "claim_task", task_id=task_id, agent_id="donor-a")
            token = claimed["lease_token"]
        bsecret = bytes.fromhex(other["donor_secret"])
        async with http_mcp_session(server.mcp_url, signer=signer_for(server, bsecret, "donor-b")) as session:
            mismatch = await invoke(
                session,
                "update_task",
                task_id=task_id,
                agent_id="donor-b",
                lease_token=token,
            )
            assert_code(mismatch, LEASE_MISMATCH)
            spoof = await invoke(
                session,
                "update_task",
                task_id=task_id,
                agent_id="donor-a",
                lease_token=token,
            )
            assert_code(spoof, AGENT_MISMATCH)
    finally:
        server_cm.__exit__(None, None, None)


def test_c09_token_is_bound_to_its_task(tmp_path: Path) -> None:
    asyncio.run(_c09(tmp_path))


async def _c09(tmp_path: Path) -> None:
    server_cm, server, _db, project, enrolled = await _federated(tmp_path)
    try:
        secret = bytes.fromhex(enrolled["donor_secret"])
        async with http_mcp_session(
            server.mcp_url, headers={"Authorization": f"Bearer {server.token}"}
        ) as steward:
            created = await plan_tasks(
                steward,
                project["id"],
                [{"title": "twelve", "role": "any"}, {"title": "thirteen", "role": "any"}],
            )
        first, second = created[0]["id"], created[1]["id"]
        async with http_mcp_session(server.mcp_url, signer=signer_for(server, secret, "donor-a")) as session:
            claimed = await call(session, "claim_task", task_id=first, agent_id="donor-a")
            await call(session, "claim_task", task_id=second, agent_id="donor-a")
            blocked = await invoke(
                session,
                "update_task",
                task_id=second,
                agent_id="donor-a",
                lease_token=claimed["lease_token"],
            )
            assert_code(blocked, LEASE_MISMATCH)
    finally:
        server_cm.__exit__(None, None, None)


def test_c10_get_lease_after_request_changes(tmp_path: Path) -> None:
    asyncio.run(_c10(tmp_path))


async def _c10(tmp_path: Path) -> None:
    server_cm, server, db, project, enrolled = await _federated(tmp_path)
    try:
        secret = bytes.fromhex(enrolled["donor_secret"])
        other = enroll_ok(server, create_invite(server)["invite_token"], "donor-b")
        async with http_mcp_session(
            server.mcp_url, headers={"Authorization": f"Bearer {server.token}"}
        ) as steward:
            created = await plan_tasks(steward, project["id"], [{"title": "slice", "role": "any"}])
            await call(steward, "register_agent", agent_id="reviewer", role="reviewer")
        task_id = created[0]["id"]
        async with http_mcp_session(server.mcp_url, signer=signer_for(server, secret, "donor-a")) as session:
            claimed = await call(session, "claim_task", task_id=task_id, agent_id="donor-a")
            before = decode_lease(claimed["lease_token"])["i"]
            submitted = await call(
                session,
                "submit_for_review",
                task_id=task_id,
                agent_id="donor-a",
                content="diff",
                lease_token=claimed["lease_token"],
            )
        async with http_mcp_session(
            server.mcp_url, headers={"Authorization": f"Bearer {server.token}"}
        ) as steward:
            await call(
                steward,
                "post_review",
                submission_id=submitted["id"],
                agent_id="reviewer",
                verdict="request_changes",
                comments="fix",
            )
        async with http_mcp_session(server.mcp_url, signer=signer_for(server, secret, "donor-a")) as session:
            fresh = await call(session, "get_lease", task_id=task_id, agent_id="donor-a")
        payload = _check(server, fresh["lease_token"], project["id"], task_id, "donor-a", db)
        assert payload["i"] == before + 2
        bsecret = bytes.fromhex(other["donor_secret"])
        async with http_mcp_session(server.mcp_url, signer=signer_for(server, bsecret, "donor-b")) as session:
            blocked = await invoke(session, "get_lease", task_id=task_id, agent_id="donor-b")
            assert_code(blocked, LEASE_MISMATCH)
    finally:
        server_cm.__exit__(None, None, None)


def test_c11_checks_and_complete_require_the_lease(tmp_path: Path) -> None:
    asyncio.run(_c11(tmp_path))


async def _c11(tmp_path: Path) -> None:
    server_cm, server, _db, project, enrolled = await _federated(tmp_path)
    try:
        secret = bytes.fromhex(enrolled["donor_secret"])
        async with http_mcp_session(
            server.mcp_url, headers={"Authorization": f"Bearer {server.token}"}
        ) as steward:
            created = await plan_tasks(
                steward,
                project["id"],
                [{"title": "check", "role": "any"}, {"title": "finish", "role": "any"}],
            )
        check_id, done_id = created[0]["id"], created[1]["id"]
        async with http_mcp_session(server.mcp_url, signer=signer_for(server, secret, "donor-a")) as session:
            check_claim = await call(session, "claim_task", task_id=check_id, agent_id="donor-a")
            missing = await invoke(
                session,
                "run_checks",
                task_id=check_id,
                command='python -c "print(1)"',
                cwd=str(tmp_path),
                agent_id="donor-a",
                lease_token="",
            )
            assert_code(missing, LEASE_REQUIRED)
            ran = await call(
                session,
                "run_checks",
                task_id=check_id,
                command='python -c "print(1)"',
                cwd=str(tmp_path),
                agent_id="donor-a",
                lease_token=check_claim["lease_token"],
            )
            assert ran["exit_code"] == 0
            done_claim = await call(session, "claim_task", task_id=done_id, agent_id="donor-a")
            await call(
                session,
                "run_checks",
                task_id=done_id,
                command='python -c "print(1)"',
                cwd=str(tmp_path),
                agent_id="donor-a",
                lease_token=done_claim["lease_token"],
            )
            blocked = await invoke(
                session,
                "complete_task",
                task_id=done_id,
                agent_id="donor-a",
                summary="shipped",
                lease_token="",
            )
            assert_code(blocked, LEASE_REQUIRED)
            finished = await call(
                session,
                "complete_task",
                task_id=done_id,
                agent_id="donor-a",
                summary="shipped",
                lease_token=done_claim["lease_token"],
            )
        assert finished["status"] == "done"
    finally:
        server_cm.__exit__(None, None, None)


def test_c12_non_federated_claim_has_a_null_lease(tmp_path: Path) -> None:
    asyncio.run(_c12(tmp_path))


async def _c12(tmp_path: Path) -> None:
    with start_http_server(tmp_path / "swarm.db", mode="optional") as server:
        async with http_mcp_session(server.mcp_url) as session:
            project = await create_project(session, "plain")
            await register_donor(session, "local-donor")
            created = await plan_tasks(session, project["id"], [{"title": "slice", "role": "any"}])
            claimed = await call(
                session, "claim_task", task_id=created[0]["id"], agent_id="local-donor"
            )
            assert "lease_token" in claimed
            assert claimed["lease_token"] is None
            submitted = await call(
                session,
                "submit_for_review",
                task_id=created[0]["id"],
                agent_id="local-donor",
                content="diff",
                lease_token="ignored-token",
            )
        assert submitted["status"] == "in_review" or submitted.get("task", {}).get("status") == "in_review"
        assert claimed["claimed_by"] == "local-donor"
        assert fetchall(tmp_path / "swarm.db", "SELECT status FROM tasks")[0]["status"] == "in_review"
