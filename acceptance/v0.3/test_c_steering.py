"""v0.3 acceptance C: proposals, weighted votes, veto, and the audit chain.

The electorate is frozen when the proposal is created. Pass, reject, expiry,
and veto follow ``contract``. The audit log is a second hash chain.
"""

from __future__ import annotations

import asyncio
from datetime import datetime
from pathlib import Path

from contract import (
    ALREADY_VOTED,
    AUDIT_HASH_FIELDS,
    GENESIS_HASH,
    NOT_ELIGIBLE,
    PROPOSAL_CLOSED,
    PROPOSAL_TTL_SECONDS,
    V02_STEER_ROUTES,
    V03_ROUTES,
    chain_hash,
    early_pass,
    early_reject,
    expiry_passes,
    quorum,
)
from support import (
    assert_code,
    assert_steer_ok,
    call,
    http_mcp_session,
    http_request,
    load_steering_spec,
    start_http_server,
    steer_post,
)


def test_steering_spec_freezes_v03_routes():
    spec = load_steering_spec()
    assert spec["version"] == "0.3"
    assert spec["auth"]["steward"]["env"] == "FORGESWARM_STEER_TOKEN"
    assert spec["auth"]["steward"]["scheme"] == "Bearer"
    assert spec["auth"]["donor"]["steward_token_code"] == "ROLE_CONFUSION"
    assert spec["csrf"]["mismatch_code"] == "CSRF_ORIGIN"
    assert spec["csrf"]["mismatch_status"] == 403
    assert spec["clock"]["env"] == "FORGESWARM_TEST_MODE"
    found = {(item["method"], item["path"]) for item in spec["endpoints"]}
    for method, path, _auth in V03_ROUTES:
        if path == "/":
            continue
        assert (method, path) in found, path
    for path in V02_STEER_ROUTES:
        assert ("POST", path) in found
    dashboard = spec["dashboard"]
    assert dashboard["path"] == "/"
    assert dashboard["state_url"] == "/api/state"
    assert "proposal-list" in dashboard["required_testids"]
    assert "steer-pause" in dashboard["required_testids"]


def test_electorate_is_snapshotted(tmp_path: Path):
    asyncio.run(_snapshot(tmp_path))


async def _snapshot(tmp_path: Path) -> None:
    db_path = tmp_path / "swarm.db"
    with start_http_server(db_path) as server:
        async with http_mcp_session(server.mcp_url) as session:
            project = await call(session, "create_project", goal="snap", constraints="")
            project_id = project["id"]
            donor_a = await call(session, "register_donor", agent_id="donor-a")
            donor_b = await call(session, "register_donor", agent_id="donor-b")
            proposal = await call(
                session,
                "create_proposal",
                project_id=project_id,
                agent_id="donor-a",
                kind="note",
                payload={"text": "freeze"},
            )
            weights = {row["agent_id"]: row["weight"] for row in proposal["electorate"]}
            assert weights == {"donor-a": 1, "donor-b": 1}
            assert proposal["electorate_weight"] == 2
            assert proposal["quorum"] == quorum(2)
            created = datetime.fromisoformat(proposal["created_at"])
            expires = datetime.fromisoformat(proposal["expires_at"])
            assert (expires - created).total_seconds() == PROPOSAL_TTL_SECONDS
            donor_c = await call(session, "register_donor", agent_id="donor-c")
            late = await session.call_tool(
                "cast_vote",
                {
                    "proposal_id": proposal["id"],
                    "agent_id": "donor-c",
                    "secret": donor_c["secret"],
                    "choice": "yes",
                },
            )
            assert_code(late, NOT_ELIGIBLE)
            assert_steer_ok(
                steer_post(
                    server.base_url,
                    "/steer/donor-tier",
                    {"agent_id": "donor-b", "tier": "tier2"},
                    server.token,
                )
            )
            voted = await call(
                session,
                "cast_vote",
                proposal_id=proposal["id"],
                agent_id="donor-b",
                secret=donor_b["secret"],
                choice="yes",
            )
            assert voted["weight"] == 1
            assert voted["status"] == "open"
            assert not early_pass(1, 2)
            listed = await call(session, "list_proposals", project_id=project_id)
            current = next(row for row in listed if row["id"] == proposal["id"])
            assert {row["agent_id"]: row["weight"] for row in current["electorate"]} == weights
            assert donor_a["secret"] not in str(current)


def test_early_pass_and_early_reject(tmp_path: Path):
    asyncio.run(_early(tmp_path))


async def _early(tmp_path: Path) -> None:
    db_path = tmp_path / "swarm.db"
    with start_http_server(db_path) as server:
        async with http_mcp_session(server.mcp_url) as session:
            project = await call(session, "create_project", goal="early", constraints="")
            project_id = project["id"]
            donors = []
            for name in ("donor-a", "donor-b", "donor-c"):
                donors.append(await call(session, "register_donor", agent_id=name))
            passing = await call(
                session,
                "create_proposal",
                project_id=project_id,
                agent_id="donor-a",
                kind="note",
                payload={"text": "pass"},
            )
            assert passing["electorate_weight"] == 3
            assert passing["quorum"] == quorum(3) == 2
            first = await call(
                session,
                "cast_vote",
                proposal_id=passing["id"],
                agent_id="donor-a",
                secret=donors[0]["secret"],
                choice="yes",
            )
            assert early_pass(1, 3) is False
            assert first["status"] == "open"
            assert first["yes_weight"] == 1
            second = await call(
                session,
                "cast_vote",
                proposal_id=passing["id"],
                agent_id="donor-b",
                secret=donors[1]["secret"],
                choice="yes",
            )
            assert early_pass(2, 3) is True
            assert second["status"] == "passed"
            assert second["yes_weight"] == 2
            closed = await session.call_tool(
                "cast_vote",
                {
                    "proposal_id": passing["id"],
                    "agent_id": "donor-c",
                    "secret": donors[2]["secret"],
                    "choice": "yes",
                },
            )
            assert_code(closed, PROPOSAL_CLOSED)

            reject_project = await call(session, "create_project", goal="reject", constraints="")
            left = await call(session, "register_donor", agent_id="no-a")
            await call(session, "register_donor", agent_id="no-b")
            failing = await call(
                session,
                "create_proposal",
                project_id=reject_project["id"],
                agent_id="no-a",
                kind="note",
                payload={"text": "no"},
            )
            assert failing["electorate_weight"] == 2
            rejected = await call(
                session,
                "cast_vote",
                proposal_id=failing["id"],
                agent_id="no-a",
                secret=left["secret"],
                choice="no",
            )
            assert early_reject(1, 2) is True
            assert rejected["status"] == "rejected"
            assert rejected["no_weight"] == 1


def test_expiry_tie_rejects_and_strict_majority_waits(tmp_path: Path):
    asyncio.run(_expiry(tmp_path))


async def _expiry(tmp_path: Path) -> None:
    db_path = tmp_path / "swarm.db"
    with start_http_server(db_path) as server:
        async with http_mcp_session(server.mcp_url) as session:
            project = await call(session, "create_project", goal="expiry", constraints="")
            project_id = project["id"]
            donor_a = await call(session, "register_donor", agent_id="donor-a")
            await call(session, "register_donor", agent_id="donor-b")
            tied = await call(
                session,
                "create_proposal",
                project_id=project_id,
                agent_id="donor-a",
                kind="note",
                payload={"text": "tie"},
            )
            assert_steer_ok(
                steer_post(
                    server.base_url,
                    "/steer/_test/advance",
                    {"seconds": PROPOSAL_TTL_SECONDS - 1},
                    server.token,
                )
            )
            still = await call(session, "list_proposals", project_id=project_id)
            assert next(row["status"] for row in still if row["id"] == tied["id"]) == "open"
            assert_steer_ok(
                steer_post(
                    server.base_url,
                    "/steer/_test/advance",
                    {"seconds": 1},
                    server.token,
                )
            )
            closed = await call(session, "list_proposals", project_id=project_id)
            tie_row = next(row for row in closed if row["id"] == tied["id"])
            assert expiry_passes(0, 0) is False
            assert tie_row["status"] == "rejected"

            for agent_id in ("donor-a", "donor-b"):
                assert_steer_ok(
                    steer_post(
                        server.base_url,
                        "/steer/donor-tier",
                        {"agent_id": agent_id, "tier": "tier1"},
                        server.token,
                    )
                )
            waiting = await call(
                session,
                "create_proposal",
                project_id=project_id,
                agent_id="donor-a",
                kind="note",
                payload={"text": "wait"},
            )
            assert waiting["electorate_weight"] == 4
            assert waiting["quorum"] == quorum(4) == 2
            voted = await call(
                session,
                "cast_vote",
                proposal_id=waiting["id"],
                agent_id="donor-a",
                secret=donor_a["secret"],
                choice="yes",
            )
            assert early_pass(2, 4) is False
            assert voted["weight"] == 2
            assert voted["status"] == "open"
            assert_steer_ok(
                steer_post(
                    server.base_url,
                    "/steer/_test/advance",
                    {"seconds": PROPOSAL_TTL_SECONDS},
                    server.token,
                )
            )
            finished = await call(session, "list_proposals", project_id=project_id)
            row = next(item for item in finished if item["id"] == waiting["id"])
            assert expiry_passes(2, 0) is True
            assert row["status"] == "passed"
            assert row["yes_weight"] == 2
            assert row["no_weight"] == 0


def test_second_vote_is_already_voted(tmp_path: Path):
    asyncio.run(_twice(tmp_path))


async def _twice(tmp_path: Path) -> None:
    db_path = tmp_path / "swarm.db"
    with start_http_server(db_path) as server:
        async with http_mcp_session(server.mcp_url) as session:
            project = await call(session, "create_project", goal="once", constraints="")
            donor_a = await call(session, "register_donor", agent_id="donor-a")
            donor_b = await call(session, "register_donor", agent_id="donor-b")
            for agent_id in ("donor-a", "donor-b"):
                assert_steer_ok(
                    steer_post(
                        server.base_url,
                        "/steer/donor-tier",
                        {"agent_id": agent_id, "tier": "tier1"},
                        server.token,
                    )
                )
            proposal = await call(
                session,
                "create_proposal",
                project_id=project["id"],
                agent_id="donor-a",
                kind="note",
                payload={"text": "once"},
            )
            assert proposal["electorate_weight"] == 4
            first = await call(
                session,
                "cast_vote",
                proposal_id=proposal["id"],
                agent_id="donor-a",
                secret=donor_a["secret"],
                choice="yes",
            )
            assert first["status"] == "open"
            duplicate = await session.call_tool(
                "cast_vote",
                {
                    "proposal_id": proposal["id"],
                    "agent_id": "donor-a",
                    "secret": donor_a["secret"],
                    "choice": "no",
                },
            )
            assert_code(duplicate, ALREADY_VOTED)
            assert donor_b["agent_id"] == "donor-b"


def test_steward_veto_leaves_the_tally(tmp_path: Path):
    asyncio.run(_veto(tmp_path))


async def _veto(tmp_path: Path) -> None:
    db_path = tmp_path / "swarm.db"
    with start_http_server(db_path) as server:
        async with http_mcp_session(server.mcp_url) as session:
            project = await call(session, "create_project", goal="veto", constraints="")
            donor = await call(session, "register_donor", agent_id="donor-a")
            other = await call(session, "register_donor", agent_id="donor-b")
            proposal = await call(
                session,
                "create_proposal",
                project_id=project["id"],
                agent_id="donor-a",
                kind="note",
                payload={"text": "hold"},
            )
            voted = await call(
                session,
                "cast_vote",
                proposal_id=proposal["id"],
                agent_id="donor-a",
                secret=donor["secret"],
                choice="yes",
            )
            assert voted["status"] == "open"
            denied = http_request(
                server.base_url,
                "POST",
                f"/steer/proposals/{proposal['id']}/veto",
                authorization=f"Bearer {donor['secret']}",
                json_body={},
            )
            assert denied.status_code == 401
            vetoed = assert_steer_ok(
                steer_post(
                    server.base_url,
                    f"/steer/proposals/{proposal['id']}/veto",
                    {},
                    server.token,
                )
            )
            assert vetoed["status"] == "vetoed"
            listed = await call(session, "list_proposals", project_id=project["id"])
            row = next(item for item in listed if item["id"] == proposal["id"])
            assert row["status"] == "vetoed"
            assert row["yes_weight"] == 1
            assert row["no_weight"] == 0
            late = await session.call_tool(
                "cast_vote",
                {
                    "proposal_id": proposal["id"],
                    "agent_id": "donor-b",
                    "secret": other["secret"],
                    "choice": "no",
                },
            )
            assert_code(late, PROPOSAL_CLOSED)
            ledger = await call(session, "get_ledger", project_id=project["id"])
            assert "passed_proposal" not in [item["kind"] for item in ledger["entries"]]
            assert [item["kind"] for item in ledger["entries"]] == ["vote"]


def test_passed_set_tier_proposal_promotes_to_tier2(tmp_path: Path):
    asyncio.run(_set_tier(tmp_path))


async def _set_tier(tmp_path: Path) -> None:
    db_path = tmp_path / "swarm.db"
    with start_http_server(db_path) as server:
        async with http_mcp_session(server.mcp_url) as session:
            project = await call(session, "create_project", goal="tier", constraints="")
            donor = await call(session, "register_donor", agent_id="donor-a")
            proposal = await call(
                session,
                "create_proposal",
                project_id=project["id"],
                agent_id="donor-a",
                kind="set_tier",
                payload={"agent_id": "donor-a", "tier": "tier2"},
            )
            voted = await call(
                session,
                "cast_vote",
                proposal_id=proposal["id"],
                agent_id="donor-a",
                secret=donor["secret"],
                choice="yes",
            )
            assert early_pass(1, 1) is True
            assert voted["status"] == "passed"
            current = await call(session, "get_donor", agent_id="donor-a")
            assert current["tier"] == "tier2"
            assert current["weight"] == 4
            assert donor["secret"] not in str(current)


def test_audit_log_is_hash_chained(tmp_path: Path):
    asyncio.run(_audit(tmp_path))


async def _audit(tmp_path: Path) -> None:
    db_path = tmp_path / "swarm.db"
    with start_http_server(db_path) as server:
        async with http_mcp_session(server.mcp_url) as session:
            project = await call(session, "create_project", goal="audit", constraints="")
            donor_a = await call(session, "register_donor", agent_id="donor-a")
            await call(session, "register_donor", agent_id="donor-b")
            proposal = await call(
                session,
                "create_proposal",
                project_id=project["id"],
                agent_id="donor-a",
                kind="note",
                payload={"text": "audit"},
            )
            await call(
                session,
                "cast_vote",
                proposal_id=proposal["id"],
                agent_id="donor-a",
                secret=donor_a["secret"],
                choice="yes",
            )
        audit = http_request(server.base_url, "GET", "/steer/audit", token=server.token)
        assert audit.status_code == 200, audit.text[:400]
        body = audit.json()
        assert body["ok"] is True
        entries = body["entries"]
        assert [row["kind"] for row in entries] == [
            "donor_registered",
            "donor_registered",
            "proposal_created",
            "vote_cast",
        ]
        assert entries[0]["payload"] == {"agent_id": "donor-a", "tier": "tier0"}
        assert entries[1]["payload"] == {"agent_id": "donor-b", "tier": "tier0"}
        assert entries[2]["payload"] == {
            "proposal_id": proposal["id"],
            "project_id": project["id"],
            "kind": "note",
        }
        assert entries[3]["payload"] == {
            "proposal_id": proposal["id"],
            "agent_id": "donor-a",
            "choice": "yes",
            "weight": 1,
        }
        assert [row["actor"] for row in entries] == [
            "donor-a",
            "donor-b",
            "donor-a",
            "donor-a",
        ]
        prev = GENESIS_HASH
        for index, entry in enumerate(entries, start=1):
            assert entry["seq"] == index
            assert entry["prev_hash"] == prev
            hashed = {key: entry[key] for key in AUDIT_HASH_FIELDS}
            assert entry["entry_hash"] == chain_hash(prev, hashed)
            prev = entry["entry_hash"]
            assert donor_a["secret"] not in str(entry)
        verified = http_request(
            server.base_url, "GET", "/steer/audit/verify", token=server.token
        )
        checked = verified.json()
        assert verified.status_code == 200
        assert checked["ok"] is True
        assert checked["entries"] == len(entries)
        assert checked["head"] == entries[-1]["entry_hash"]


def test_advance_is_404_without_test_mode(tmp_path: Path):
    db_path = tmp_path / "swarm.db"
    with start_http_server(db_path, test_mode=False) as server:
        response = steer_post(
            server.base_url,
            "/steer/_test/advance",
            {"seconds": 5},
            server.token,
        )
        assert response.status_code == 404
