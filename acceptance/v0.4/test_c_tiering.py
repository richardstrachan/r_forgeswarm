"""v0.4 acceptance C: auto tiering, hysteresis, and pins (§6)."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

from contract import (
    AGENT_UNKNOWN,
    COOLDOWN_SECONDS,
    EMERGENCY_DEMOTE_SCORE,
    MIN_DISTINCT_REVIEWERS_TIER2,
    MIN_N_PROMOTE,
    PIN_NOT_FOUND,
    PROMOTE,
    SNAPSHOT_KEYS,
    TIER_AUDIT_KEYS,
)
from probe_ref import decide, gen_items
from support import (
    advance,
    assert_http_code,
    assert_steer_ok,
    call,
    claim,
    create_project,
    fetchall,
    http_mcp_session,
    http_request,
    passing_checks,
    plan_tasks,
    register_donor,
    run_check,
    set_tier,
    start_http_server,
    steer_post,
)


async def _view(session, agent_id: str) -> dict:
    routing = await call(session, "get_routing", agent_id=agent_id)
    return next(row for row in routing["donors"] if row["agent_id"] == agent_id)


async def _calibrate(session, agent_id: str, secret: str, role: str = "implementer") -> None:
    oracle = gen_items(agent_id, role, 1)
    opened = await call(
        session, "start_probe", agent_id=agent_id, secret=secret, role=role
    )
    graded = await call(
        session,
        "submit_probe",
        probe_id=opened["probe_id"],
        agent_id=agent_id,
        secret=secret,
        answers=[item["expected"] for item in oracle],
    )
    assert graded["passed"] is True


async def _fail_once(session, project_id: int, agent_id: str, cwd: str, title: str) -> None:
    created = await plan_tasks(
        session, project_id, [{"title": title, "role": "implementer", "priority": 1}]
    )
    task_id = created[0]["id"]
    await claim(session, task_id, agent_id)
    await run_check(session, task_id, cwd, passed=False, agent_id=agent_id)


async def _approve(
    session, project_id: int, author: str, reviewer: str, cwd: str, title: str
) -> None:
    created = await plan_tasks(
        session, project_id, [{"title": title, "role": "implementer", "priority": 1}]
    )
    task_id = created[0]["id"]
    await claim(session, task_id, author)
    await run_check(session, task_id, cwd, passed=True, agent_id=author)
    submission = await call(
        session, "submit_for_review", task_id=task_id, agent_id=author, content="ok"
    )
    await call(
        session,
        "post_review",
        submission_id=submission["id"],
        agent_id=reviewer,
        verdict="approve",
        comments="ok",
    )


def _history(server, agent_id: str) -> list[dict]:
    response = http_request(
        server.base_url,
        "GET",
        "/steer/tier-history",
        token=server.token,
        params={"agent_id": agent_id},
    )
    body = assert_steer_ok(response)
    return body["entries"]


def test_c01_no_promotion_without_a_passed_probe(tmp_path: Path) -> None:
    asyncio.run(_c01(tmp_path))


async def _c01(tmp_path: Path) -> None:
    cwd = str(tmp_path)
    with start_http_server(tmp_path / "swarm.db") as server:
        async with http_mcp_session(server.mcp_url) as session:
            await register_donor(session, "worker")
            project = await create_project(session, "noprobe")
            await passing_checks(session, project["id"], "worker", 11, cwd)
            view = await _view(session, "worker")
            assert view["tier"] == "tier0"
            assert view["n_total"] >= MIN_N_PROMOTE["tier0"]
            assert view["tier_score"] >= PROMOTE["tier0"]
            assert view["calibration"]["implementer"]["status"] != "passed"


def test_c02_promote_boundary_and_snapshot(tmp_path: Path) -> None:
    asyncio.run(_c02(tmp_path))


async def _c02(tmp_path: Path) -> None:
    assert decide("tier0", 699, 6, True, 0, False, False) == ("tier0", "hold")
    assert decide("tier0", PROMOTE["tier0"], 6, True, 0, False, False) == ("tier1", "promote")
    cwd = str(tmp_path)
    with start_http_server(tmp_path / "swarm.db") as server:
        async with http_mcp_session(server.mcp_url) as session:
            donor = await register_donor(session, "worker")
            project = await create_project(session, "boundary")
            await _calibrate(session, "worker", donor["secret"])
            await passing_checks(session, project["id"], "worker", 9, cwd)
            held = await _view(session, "worker")
            assert held["tier"] == "tier0"
            assert held["n_total"] >= MIN_N_PROMOTE["tier0"]
            assert held["tier_score"] < PROMOTE["tier0"]
            await passing_checks(session, project["id"], "worker", 1, cwd)
            promoted = await _view(session, "worker")
            assert promoted["tier"] == "tier1"
            assert promoted["tier_score"] >= PROMOTE["tier0"]
            entries = _history(server, "worker")
            assert len(entries) == 1
            row = entries[0]
            assert row["source"] == "auto"
            assert row["reason"] == "promote"
            assert row["from_tier"] == "tier0"
            assert row["to_tier"] == "tier1"
            snapshot = json.loads(row["snapshot"])
            assert set(snapshot) == set(SNAPSHOT_KEYS)
            assert snapshot["calibrated"] is True
            assert snapshot["tier_score"] == promoted["tier_score"]
            assert snapshot["n_total"] == promoted["n_total"]


def test_c03_auto_change_is_audited(tmp_path: Path) -> None:
    asyncio.run(_c03(tmp_path))


async def _c03(tmp_path: Path) -> None:
    cwd = str(tmp_path)
    with start_http_server(tmp_path / "swarm.db") as server:
        async with http_mcp_session(server.mcp_url) as session:
            donor = await register_donor(session, "worker")
            project = await create_project(session, "audit")
            await _calibrate(session, "worker", donor["secret"])
            await passing_checks(session, project["id"], "worker", 10, cwd)
            audit = http_request(server.base_url, "GET", "/steer/audit", token=server.token)
            body = assert_steer_ok(audit)
            changes = [row for row in body["entries"] if row["kind"] == "tier_auto_changed"]
            assert len(changes) == 1
            payload = changes[0]["payload"]
            assert set(payload) == set(TIER_AUDIT_KEYS)
            assert payload["agent_id"] == "worker"
            assert payload["from"] == "tier0"
            assert payload["to"] == "tier1"
            assert payload["reason"] == "promote"
            assert isinstance(payload["tier_score"], int)
            assert isinstance(payload["n_total"], int)
            verified = http_request(
                server.base_url, "GET", "/steer/audit/verify", token=server.token
            )
            assert assert_steer_ok(verified)["ok"] is True


def test_c04_hysteresis_and_no_instant_flip(tmp_path: Path) -> None:
    asyncio.run(_c04(tmp_path))


async def _c04(tmp_path: Path) -> None:
    assert decide("tier1", 600, 16, True, 0, False, False) == ("tier1", "hold")
    assert decide("tier1", 449, 16, True, 0, False, False) == ("tier0", "demote")
    assert decide("tier0", 700, 16, True, 0, True, False) == ("tier0", "cooldown")
    cwd = str(tmp_path)
    with start_http_server(tmp_path / "swarm.db") as server:
        async with http_mcp_session(server.mcp_url) as session:
            donor = await register_donor(session, "worker")
            project = await create_project(session, "hysteresis")
            project_id = project["id"]
            await _calibrate(session, "worker", donor["secret"])
            await passing_checks(session, project_id, "worker", 10, cwd)
            assert (await _view(session, "worker"))["tier"] == "tier1"
            advance(server, COOLDOWN_SECONDS)
            saw_hold = False
            for index in range(40):
                view = await _view(session, "worker")
                if view["tier_score"] < 450:
                    break
                if view["tier_score"] < PROMOTE["tier0"]:
                    assert view["tier"] == "tier1"
                    saw_hold = True
                await _fail_once(session, project_id, "worker", cwd, f"low-{index}")
            else:
                raise AssertionError("score never fell below 450")
            assert saw_hold
            demoted = await _view(session, "worker")
            assert demoted["tier"] == "tier0"
            assert demoted["tier_score"] < 450
            for index in range(40):
                view = await _view(session, "worker")
                if view["tier_score"] >= PROMOTE["tier0"]:
                    break
                await passing_checks(session, project_id, "worker", 1, cwd)
            else:
                raise AssertionError("score never climbed back to 700")
            blocked = await _view(session, "worker")
            assert blocked["tier_score"] >= PROMOTE["tier0"]
            assert blocked["tier"] == "tier0"
            assert blocked["next_eval"]["reason"] == "cooldown"
            advance(server, COOLDOWN_SECONDS)
            await call(session, "evaluate_tiers", agent_id="worker")
            assert (await _view(session, "worker"))["tier"] == "tier1"


def test_c05_cooldown_and_emergency_demote(tmp_path: Path) -> None:
    asyncio.run(_c05(tmp_path))


async def _c05(tmp_path: Path) -> None:
    cwd = str(tmp_path)
    with start_http_server(tmp_path / "swarm.db") as server:
        async with http_mcp_session(server.mcp_url) as session:
            donor = await register_donor(session, "cooled")
            project = await create_project(session, "cool")
            project_id = project["id"]
            await _calibrate(session, "cooled", donor["secret"])
            await passing_checks(session, project_id, "cooled", 10, cwd)
            for index in range(40):
                view = await _view(session, "cooled")
                if EMERGENCY_DEMOTE_SCORE <= view["tier_score"] < 450:
                    break
                await _fail_once(session, project_id, "cooled", cwd, f"cool-{index}")
            else:
                raise AssertionError("did not land in the cooldown demote band")
            held = await _view(session, "cooled")
            assert held["tier"] == "tier1"
            assert held["next_eval"]["reason"] == "cooldown"
            advance(server, COOLDOWN_SECONDS - 1)
            await call(session, "evaluate_tiers", agent_id="cooled")
            assert (await _view(session, "cooled"))["tier"] == "tier1"
            assert (await _view(session, "cooled"))["next_eval"]["reason"] == "cooldown"
            advance(server, 1)
            await call(session, "evaluate_tiers", agent_id="cooled")
            demoted = await _view(session, "cooled")
            assert demoted["tier"] == "tier0"
            reasons = [row["reason"] for row in _history(server, "cooled")]
            assert "demote" in reasons

            other = await register_donor(session, "panic")
            await _calibrate(session, "panic", other["secret"])
            await passing_checks(session, project_id, "panic", 10, cwd)
            assert (await _view(session, "panic"))["tier"] == "tier1"
            created = await plan_tasks(
                session,
                project_id,
                [{"title": f"panic-{i}", "role": "implementer"} for i in range(4)],
            )
            for row in created:
                await claim(session, row["id"], "panic")
                for _ in range(3):
                    await run_check(session, row["id"], cwd, passed=False, agent_id="panic")
            crashed = await _view(session, "panic")
            assert crashed["tier_score"] < EMERGENCY_DEMOTE_SCORE
            assert crashed["tier"] == "tier0"
            assert any(row["reason"] == "emergency_demote" for row in _history(server, "panic"))


def test_c06_tier2_needs_score_volume_and_reviewers(tmp_path: Path) -> None:
    asyncio.run(_c06(tmp_path))


async def _c06(tmp_path: Path) -> None:
    assert decide("tier1", 850, 19, True, 3, False, False) == ("tier1", "hold")
    assert decide("tier1", 849, 20, True, 3, False, False) == ("tier1", "hold")
    assert decide("tier1", 850, 20, True, 2, False, False) == ("tier1", "hold")
    assert decide("tier1", 850, MIN_N_PROMOTE["tier1"], True, 3, False, False) == (
        "tier2",
        "promote",
    )
    cwd = str(tmp_path)
    with start_http_server(tmp_path / "swarm.db") as server:
        async with http_mcp_session(server.mcp_url) as session:
            donor = await register_donor(session, "senior")
            project = await create_project(session, "tier2")
            project_id = project["id"]
            await _calibrate(session, "senior", donor["secret"])
            await passing_checks(session, project_id, "senior", 10, cwd)
            assert (await _view(session, "senior"))["tier"] == "tier1"
            for name in ("rev-a", "rev-b", "rev-c"):
                await register_donor(session, name)
                await _approve(session, project_id, "senior", name, cwd, f"by-{name}")
            short = await _view(session, "senior")
            assert short["tier"] == "tier1"
            assert short["tier_score"] < PROMOTE["tier1"]

            strong = await register_donor(session, "strong")
            await _calibrate(session, "strong", strong["secret"])
            await passing_checks(session, project_id, "strong", 29, cwd)
            high = await _view(session, "strong")
            assert high["tier"] == "tier1"
            assert high["tier_score"] >= PROMOTE["tier1"]
            assert high["n_total"] >= MIN_N_PROMOTE["tier1"]
            advance(server, COOLDOWN_SECONDS)
            await call(session, "evaluate_tiers", agent_id="strong")
            assert (await _view(session, "strong"))["tier"] == "tier1"
            for name in ("rev-a", "rev-b"):
                await _approve(session, project_id, "strong", name, cwd, f"strong-{name}")
            assert (await _view(session, "strong"))["tier"] == "tier1"
            await _approve(session, project_id, "strong", "rev-c", cwd, "strong-rev-c")
            topped = await _view(session, "strong")
            assert topped["tier"] == "tier2"
            assert topped["n_total"] >= MIN_N_PROMOTE["tier1"]
            distinct = fetchall(
                server.db_path,
                "SELECT COUNT(DISTINCT counterparty) AS n FROM role_events "
                "WHERE agent_id=? AND kind='review_approved' AND weight>0",
                ("strong",),
            )[0]["n"]
            assert distinct >= MIN_DISTINCT_REVIEWERS_TIER2


def test_c07_steward_pin_blocks_auto_tier(tmp_path: Path) -> None:
    asyncio.run(_c07(tmp_path))


async def _c07(tmp_path: Path) -> None:
    db = tmp_path / "swarm.db"
    cwd = str(tmp_path)
    with start_http_server(db) as server:
        async with http_mcp_session(server.mcp_url) as session:
            await register_donor(session, "pinned")
            before = http_request(server.base_url, "GET", "/steer/audit", token=server.token)
            before_n = len(assert_steer_ok(before)["entries"])
            body = set_tier(server, "pinned", "tier2")
            assert "pin_id" in body
            assert body["tier"] == "tier2"
            assert body["weight"] == 4
            project = await create_project(session, "pin")
            for index in range(6):
                await _fail_once(session, project["id"], "pinned", cwd, f"bad-{index}")
            await call(session, "evaluate_tiers", agent_id="pinned")
            view = await _view(session, "pinned")
            assert view["tier"] == "tier2"
            assert view["next_eval"]["decision"] == "hold"
            assert view["next_eval"]["reason"] == "pinned"
            after = http_request(server.base_url, "GET", "/steer/audit", token=server.token)
            assert len(assert_steer_ok(after)["entries"]) == before_n
            rows = _history(server, "pinned")
            assert rows[-1]["source"] == "steward"
            assert rows[-1]["reason"] == "steward_set"


def test_c08_pin_expiry_starts_cooldown(tmp_path: Path) -> None:
    asyncio.run(_c08(tmp_path))


async def _c08(tmp_path: Path) -> None:
    cwd = str(tmp_path)
    db = tmp_path / "swarm.db"
    with start_http_server(db) as server:
        async with http_mcp_session(server.mcp_url) as session:
            donor = await register_donor(session, "worker")
            project = await create_project(session, "expiry")
            await _calibrate(session, "worker", donor["secret"])
            await passing_checks(session, project["id"], "worker", 10, cwd)
            # Promotion may already have happened. Pin back to tier0.
            set_tier(server, "worker", "tier0", pin_ttl_seconds=100)
            assert (await _view(session, "worker"))["tier"] == "tier0"
            advance(server, 101)
            await call(session, "evaluate_tiers", agent_id="worker")
            pins = fetchall(
                db,
                "SELECT released_at, expires_at FROM tier_pins WHERE agent_id=? ORDER BY id",
                ("worker",),
            )
            assert pins[-1]["released_at"] == pins[-1]["expires_at"]
            held = await _view(session, "worker")
            assert held["tier"] == "tier0"
            assert held["next_eval"]["reason"] == "cooldown"
            advance(server, COOLDOWN_SECONDS)
            await call(session, "evaluate_tiers", agent_id="worker")
            assert (await _view(session, "worker"))["tier"] == "tier1"


def test_c09_pin_release_and_indefinite_ttl(tmp_path: Path) -> None:
    asyncio.run(_c09(tmp_path))


async def _c09(tmp_path: Path) -> None:
    with start_http_server(tmp_path / "swarm.db") as server:
        async with http_mcp_session(server.mcp_url) as session:
            await register_donor(session, "worker")
            negative = steer_post(
                server.base_url,
                "/steer/donor-tier",
                {"agent_id": "worker", "tier": "tier1", "pin_ttl_seconds": -1},
                server.token,
            )
            assert negative.status_code == 400
            indefinite = set_tier(server, "worker", "tier2", pin_ttl_seconds=0)
            assert indefinite.get("pin_expires_at") in (None, "")
            advance(server, 10**6)
            await call(session, "evaluate_tiers", agent_id="worker")
            view = await _view(session, "worker")
            assert view["tier"] == "tier2"
            assert view["next_eval"]["reason"] == "pinned"
            released = steer_post(
                server.base_url,
                "/steer/donor-pin-release",
                {"agent_id": "worker"},
                server.token,
            )
            assert_steer_ok(released)
            missing = steer_post(
                server.base_url,
                "/steer/donor-pin-release",
                {"agent_id": "worker"},
                server.token,
            )
            assert_http_code(missing, 404, PIN_NOT_FOUND)


def test_c10_passed_proposal_pins_the_tier(tmp_path: Path) -> None:
    asyncio.run(_c10(tmp_path))


async def _c10(tmp_path: Path) -> None:
    db = tmp_path / "swarm.db"
    cwd = str(tmp_path)
    with start_http_server(db) as server:
        async with http_mcp_session(server.mcp_url) as session:
            project = await create_project(session, "proposal")
            donor = await register_donor(session, "worker")
            proposal = await call(
                session,
                "create_proposal",
                project_id=project["id"],
                agent_id="worker",
                kind="set_tier",
                payload={"agent_id": "worker", "tier": "tier2"},
            )
            passed = await call(
                session,
                "cast_vote",
                proposal_id=proposal["id"],
                agent_id="worker",
                secret=donor["secret"],
                choice="yes",
            )
            assert passed["status"] == "passed"
            pins = fetchall(
                db,
                "SELECT source, source_ref, released_at FROM tier_pins WHERE agent_id=?",
                ("worker",),
            )
            assert pins[-1]["source"] == "proposal"
            assert pins[-1]["source_ref"] == str(proposal["id"])
            assert pins[-1]["released_at"] is None
            for index in range(8):
                await _fail_once(session, project["id"], "worker", cwd, f"nope-{index}")
            await call(session, "evaluate_tiers", agent_id="worker")
            assert (await _view(session, "worker"))["tier"] == "tier2"
            assert (await _view(session, "worker"))["next_eval"]["reason"] == "pinned"


def test_c11_evaluate_is_idempotent_and_one_step(tmp_path: Path) -> None:
    asyncio.run(_c11(tmp_path))


async def _c11(tmp_path: Path) -> None:
    cwd = str(tmp_path)
    with start_http_server(tmp_path / "swarm.db") as server:
        async with http_mcp_session(server.mcp_url) as session:
            donor = await register_donor(session, "worker")
            for name in ("rev-a", "rev-b", "rev-c"):
                await register_donor(session, name)
            project = await create_project(session, "once")
            await _calibrate(session, "worker", donor["secret"])
            await passing_checks(session, project["id"], "worker", 29, cwd)
            for name in ("rev-a", "rev-b", "rev-c"):
                await _approve(session, project["id"], "worker", name, cwd, f"wide-{name}")
            view = await _view(session, "worker")
            assert view["tier"] == "tier1"
            assert view["tier_score"] >= PROMOTE["tier1"]
            before = len(_history(server, "worker"))
            await call(session, "evaluate_tiers", agent_id="worker")
            await call(session, "evaluate_tiers", agent_id="worker")
            assert len(_history(server, "worker")) == before == 1
            assert (await _view(session, "worker"))["tier"] == "tier1"
            unknown = await invoke_unknown(session)
            assert unknown == AGENT_UNKNOWN


async def invoke_unknown(session) -> str:
    from support import assert_code, invoke

    result = await invoke(session, "evaluate_tiers", agent_id="missing-donor")
    assert_code(result, AGENT_UNKNOWN)
    return AGENT_UNKNOWN


def test_c12_proposal_weights_stay_frozen(tmp_path: Path) -> None:
    asyncio.run(_c12(tmp_path))


async def _c12(tmp_path: Path) -> None:
    db = tmp_path / "swarm.db"
    cwd = str(tmp_path)
    with start_http_server(db) as server:
        async with http_mcp_session(server.mcp_url) as session:
            project = await create_project(session, "frozen")
            donor = await register_donor(session, "worker")
            proposal = await call(
                session,
                "create_proposal",
                project_id=project["id"],
                agent_id="worker",
                kind="note",
                payload={"text": "keep"},
            )
            assert proposal["electorate"] == [{"agent_id": "worker", "weight": 1}]
            await call(
                session,
                "cast_vote",
                proposal_id=proposal["id"],
                agent_id="worker",
                secret=donor["secret"],
                choice="yes",
            )
            await _calibrate(session, "worker", donor["secret"])
            await passing_checks(session, project["id"], "worker", 10, cwd)
            assert (await _view(session, "worker"))["tier"] == "tier1"
            listed = await call(session, "list_proposals", project_id=project["id"])
            old = next(row for row in listed if row["id"] == proposal["id"])
            assert old["electorate"] == [{"agent_id": "worker", "weight": 1}]
            vote = fetchall(
                db,
                "SELECT weight FROM votes WHERE proposal_id=? AND agent_id=?",
                (proposal["id"], "worker"),
            )
            assert vote[0]["weight"] == 1
            fresh = await call(
                session,
                "create_proposal",
                project_id=project["id"],
                agent_id="worker",
                kind="note",
                payload={"text": "later"},
            )
            assert fresh["electorate"] == [{"agent_id": "worker", "weight": 2}]
