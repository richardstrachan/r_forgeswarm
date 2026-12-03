"""v0.4 acceptance D: claim_next_task pull dispatch (§7)."""

from __future__ import annotations

import asyncio
import sqlite3
from contextlib import AsyncExitStack
from pathlib import Path

from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client

from contract import (
    AGENT_UNKNOWN,
    CALIBRATION_REQUIRED,
    LEDGER_TASK_UNITS,
    NO_ELIGIBLE_TASK,
    PAUSED,
    PROBATION_LIMIT,
    QUOTA_EXCEEDED,
    RATE_LIMITED,
)
from probe_ref import gen_items
from support import (
    advance,
    assert_code,
    assert_text,
    call,
    claim,
    create_project,
    http_mcp_session,
    http_request,
    invoke,
    plan_tasks,
    register_donor,
    run_check,
    set_tier,
    start_http_server,
    steer_post,
    tool_payload,
    tool_text,
)


async def _calibrate(session, agent_id: str, secret: str, role: str) -> None:
    oracle = gen_items(agent_id, role, 1)
    opened = await call(session, "start_probe", agent_id=agent_id, secret=secret, role=role)
    await call(
        session,
        "submit_probe",
        probe_id=opened["probe_id"],
        agent_id=agent_id,
        secret=secret,
        answers=[item["expected"] for item in oracle],
    )


def test_d01_unknown_and_non_donor_agents(tmp_path: Path) -> None:
    asyncio.run(_d01(tmp_path))


async def _d01(tmp_path: Path) -> None:
    with start_http_server(tmp_path / "swarm.db") as server:
        async with http_mcp_session(server.mcp_url) as session:
            project = await create_project(session, "who")
            missing = await invoke(
                session, "claim_next_task", agent_id="ghost", project_id=project["id"]
            )
            assert_code(missing, AGENT_UNKNOWN)
            await call(session, "register_agent", agent_id="plain-agent", role="implementer")
            plain = await invoke(
                session, "claim_next_task", agent_id="plain-agent", project_id=project["id"]
            )
            assert_code(plain, AGENT_UNKNOWN)


def test_d02_paused_project(tmp_path: Path) -> None:
    asyncio.run(_d02(tmp_path))


async def _d02(tmp_path: Path) -> None:
    with start_http_server(tmp_path / "swarm.db") as server:
        async with http_mcp_session(server.mcp_url) as session:
            project = await create_project(session, "paused")
            await register_donor(session, "worker")
            steer_post(server.base_url, "/steer/pause", {"project_id": project["id"]}, server.token)
            result = await invoke(
                session, "claim_next_task", agent_id="worker", project_id=project["id"]
            )
            assert_code(result, PAUSED)


def test_d03_empty_board_counts(tmp_path: Path) -> None:
    asyncio.run(_d03(tmp_path))


async def _d03(tmp_path: Path) -> None:
    with start_http_server(tmp_path / "swarm.db") as server:
        async with http_mcp_session(server.mcp_url) as session:
            project = await create_project(session, "empty")
            donor = await register_donor(session, "worker")
            await _calibrate(session, "worker", donor["secret"], "implementer")
            result = await invoke(
                session, "claim_next_task", agent_id="worker", project_id=project["id"]
            )
            assert_code(result, NO_ELIGIBLE_TASK)
            assert_text(result, "NO_ELIGIBLE_TASK: open=0 blocked=0 tier=0 caps=0 calibration=0")


def test_d04_calibration_gate_then_claim(tmp_path: Path) -> None:
    asyncio.run(_d04(tmp_path))


async def _d04(tmp_path: Path) -> None:
    with start_http_server(tmp_path / "swarm.db") as server:
        async with http_mcp_session(server.mcp_url) as session:
            project = await create_project(session, "cal")
            donor = await register_donor(session, "worker")
            await plan_tasks(
                session, project["id"], [{"title": "impl", "role": "implementer", "priority": 1}]
            )
            blocked = await invoke(
                session, "claim_next_task", agent_id="worker", project_id=project["id"]
            )
            assert_code(blocked, CALIBRATION_REQUIRED)
            assert_text(blocked, "CALIBRATION_REQUIRED: role implementer")
            await _calibrate(session, "worker", donor["secret"], "implementer")
            claimed = await call(
                session, "claim_next_task", agent_id="worker", project_id=project["id"]
            )
            assert claimed["task"]["status"] == "claimed"
            assert claimed["task"]["claimed_by"] == "worker"
            assert claimed["role"] == "implementer"


def test_d05_priority_then_affinity_then_id(tmp_path: Path) -> None:
    asyncio.run(_d05(tmp_path))


async def _d05(tmp_path: Path) -> None:
    cwd = str(tmp_path)
    with start_http_server(tmp_path / "swarm.db") as server:
        async with http_mcp_session(server.mcp_url) as session:
            project = await create_project(session, "order")
            donor = await register_donor(session, "worker")
            await _calibrate(session, "worker", donor["secret"], "implementer")
            await _calibrate(session, "worker", donor["secret"], "reviewer")
            set_tier(server, "worker", "tier1")
            created = await plan_tasks(
                session,
                project["id"],
                [
                    {"title": "rev", "role": "reviewer", "priority": 2},
                    {"title": "impl-a", "role": "implementer", "priority": 1},
                    {"title": "impl-b", "role": "implementer", "priority": 1},
                ],
            )
            assert [row["id"] for row in created] == [1, 2, 3]
            first = await call(
                session, "claim_next_task", agent_id="worker", project_id=project["id"]
            )
            assert first["task"]["id"] == 2
            await claim(session, created[2]["id"], "worker")

            # Raise implementer score above reviewer, then offer one task of each role.
            await passing_checks_for(session, project["id"], "worker", 2, cwd)
            mixed = await plan_tasks(
                session,
                project["id"],
                [
                    {"title": "role-rev", "role": "reviewer", "priority": 1},
                    {"title": "role-impl", "role": "implementer", "priority": 1},
                ],
            )
            picked = await call(
                session, "claim_next_task", agent_id="worker", project_id=project["id"]
            )
            assert picked["task"]["id"] == mixed[1]["id"]
            assert picked["role"] == "implementer"
            assert picked["affinity"] > 0

            twins = await plan_tasks(
                session,
                project["id"],
                [
                    {"title": "twin-b", "role": "implementer", "priority": 1},
                    {"title": "twin-a", "role": "implementer", "priority": 1},
                ],
            )
            # The previous claim may still be open. tier1 is not probation-limited.
            # Finish nothing; both twins are eligible and the lower id wins.
            tied = await call(
                session, "claim_next_task", agent_id="worker", project_id=project["id"]
            )
            assert tied["task"]["id"] == min(row["id"] for row in twins)


async def passing_checks_for(session, project_id, agent, count, cwd) -> None:
    from support import passing_checks

    await passing_checks(session, project_id, agent, count, cwd)


def test_d06_min_tier_is_counted(tmp_path: Path) -> None:
    asyncio.run(_d06(tmp_path))


async def _d06(tmp_path: Path) -> None:
    with start_http_server(tmp_path / "swarm.db") as server:
        async with http_mcp_session(server.mcp_url) as session:
            project = await create_project(session, "tier")
            donor = await register_donor(session, "worker")
            await _calibrate(session, "worker", donor["secret"], "implementer")
            await plan_tasks(
                session,
                project["id"],
                [{"title": "high", "role": "implementer", "min_tier": "tier1"}],
            )
            result = await invoke(
                session, "claim_next_task", agent_id="worker", project_id=project["id"]
            )
            assert_code(result, NO_ELIGIBLE_TASK)
            assert_text(result, "NO_ELIGIBLE_TASK: open=1 blocked=0 tier=1 caps=0 calibration=0")


def test_d07_missing_capability_is_counted(tmp_path: Path) -> None:
    asyncio.run(_d07(tmp_path))


async def _d07(tmp_path: Path) -> None:
    with start_http_server(tmp_path / "swarm.db") as server:
        async with http_mcp_session(server.mcp_url) as session:
            project = await create_project(session, "caps")
            donor = await register_donor(session, "worker", capabilities=["review"])
            await _calibrate(session, "worker", donor["secret"], "implementer")
            await plan_tasks(
                session,
                project["id"],
                [{"title": "build", "role": "implementer", "required_caps": ["build"]}],
            )
            result = await invoke(
                session, "claim_next_task", agent_id="worker", project_id=project["id"]
            )
            assert_code(result, NO_ELIGIBLE_TASK)
            assert_text(result, "NO_ELIGIBLE_TASK: open=1 blocked=0 tier=0 caps=1 calibration=0")


def test_d08_dependency_blocks_until_done(tmp_path: Path) -> None:
    asyncio.run(_d08(tmp_path))


async def _d08(tmp_path: Path) -> None:
    cwd = str(tmp_path)
    with start_http_server(tmp_path / "swarm.db") as server:
        async with http_mcp_session(server.mcp_url) as session:
            project = await create_project(session, "deps")
            donor = await register_donor(session, "worker")
            await _calibrate(session, "worker", donor["secret"], "implementer")
            created = await plan_tasks(
                session,
                project["id"],
                [
                    {"title": "first", "role": "implementer", "priority": 1},
                    {"title": "second", "role": "implementer", "priority": 1, "depends_on": [0]},
                ],
            )
            # Claim and finish the dependency through the v0.3 path so the
            # blocked count is observable before it becomes eligible.
            await claim(session, created[0]["id"], "worker")
            blocked = await invoke(
                session, "claim_next_task", agent_id="worker", project_id=project["id"]
            )
            # tier0 holds the dependency, so probation fires before the count.
            set_tier(server, "worker", "tier1")
            blocked = await invoke(
                session, "claim_next_task", agent_id="worker", project_id=project["id"]
            )
            assert_code(blocked, NO_ELIGIBLE_TASK)
            assert_text(blocked, "blocked=1")
            await run_check(session, created[0]["id"], cwd, passed=True, agent_id="worker")
            await call(
                session,
                "complete_task",
                task_id=created[0]["id"],
                agent_id="worker",
                summary="done",
            )
            nxt = await call(
                session, "claim_next_task", agent_id="worker", project_id=project["id"]
            )
            assert nxt["task"]["id"] == created[1]["id"]


def test_d09_call_cap(tmp_path: Path) -> None:
    asyncio.run(_d09(tmp_path))


async def _d09(tmp_path: Path) -> None:
    with start_http_server(tmp_path / "swarm.db") as server:
        async with http_mcp_session(server.mcp_url) as session:
            project = await create_project(session, "quota")
            donor = await register_donor(session, "worker", call_cap=1)
            await _calibrate(session, "worker", donor["secret"], "implementer")
            set_tier(server, "worker", "tier1")
            await plan_tasks(
                session,
                project["id"],
                [
                    {"title": "one", "role": "implementer"},
                    {"title": "two", "role": "implementer"},
                ],
            )
            await call(session, "claim_next_task", agent_id="worker", project_id=project["id"])
            limited = await invoke(
                session, "claim_next_task", agent_id="worker", project_id=project["id"]
            )
            assert_code(limited, QUOTA_EXCEEDED)


def test_d10_rate_limit_resets_after_a_minute(tmp_path: Path) -> None:
    asyncio.run(_d10(tmp_path))


async def _d10(tmp_path: Path) -> None:
    with start_http_server(tmp_path / "swarm.db") as server:
        async with http_mcp_session(server.mcp_url) as session:
            project = await create_project(session, "rate")
            donor = await register_donor(session, "worker", rate_per_min=1)
            await _calibrate(session, "worker", donor["secret"], "implementer")
            set_tier(server, "worker", "tier1")
            await plan_tasks(
                session,
                project["id"],
                [
                    {"title": "one", "role": "implementer"},
                    {"title": "two", "role": "implementer"},
                ],
            )
            await call(session, "claim_next_task", agent_id="worker", project_id=project["id"])
            limited = await invoke(
                session, "claim_next_task", agent_id="worker", project_id=project["id"]
            )
            assert_code(limited, RATE_LIMITED)
            advance(server, 60)
            again = await call(
                session, "claim_next_task", agent_id="worker", project_id=project["id"]
            )
            assert again["task"]["status"] == "claimed"


def test_d11_tier0_probation_limit(tmp_path: Path) -> None:
    asyncio.run(_d11(tmp_path))


async def _d11(tmp_path: Path) -> None:
    with start_http_server(tmp_path / "swarm.db") as server:
        async with http_mcp_session(server.mcp_url) as session:
            project = await create_project(session, "probation")
            donor = await register_donor(session, "worker")
            await _calibrate(session, "worker", donor["secret"], "implementer")
            created = await plan_tasks(
                session,
                project["id"],
                [
                    {"title": "held", "role": "implementer"},
                    {"title": "next", "role": "implementer"},
                ],
            )
            await claim(session, created[0]["id"], "worker")
            limited = await invoke(
                session, "claim_next_task", agent_id="worker", project_id=project["id"]
            )
            assert_code(limited, PROBATION_LIMIT)
            set_tier(server, "worker", "tier1")
            nxt = await call(
                session, "claim_next_task", agent_id="worker", project_id=project["id"]
            )
            assert nxt["task"]["id"] == created[1]["id"]


def test_d12_any_role_uses_the_best_calibrated_score(tmp_path: Path) -> None:
    asyncio.run(_d12(tmp_path))


async def _d12(tmp_path: Path) -> None:
    cwd = str(tmp_path)
    with start_http_server(tmp_path / "swarm.db") as server:
        async with http_mcp_session(server.mcp_url) as session:
            project = await create_project(session, "any")
            donor = await register_donor(session, "worker")
            await _calibrate(session, "worker", donor["secret"], "planner")
            await _calibrate(session, "worker", donor["secret"], "implementer")
            await passing_checks_for(session, project["id"], "worker", 2, cwd)
            set_tier(server, "worker", "tier1")
            # The two passes are still claimed. Open one untyped task.
            await plan_tasks(session, project["id"], [{"title": "free", "role": "any", "priority": 1}])
            claimed = await call(
                session, "claim_next_task", agent_id="worker", project_id=project["id"]
            )
            assert claimed["role"] == "implementer"


def test_d13_frozen_and_leased_tasks_are_skipped(tmp_path: Path) -> None:
    asyncio.run(_d13(tmp_path))


async def _d13(tmp_path: Path) -> None:
    cwd = str(tmp_path)
    with start_http_server(tmp_path / "swarm.db") as server:
        async with http_mcp_session(server.mcp_url) as session:
            project = await create_project(session, "skip")
            donor = await register_donor(session, "worker")
            await _calibrate(session, "worker", donor["secret"], "implementer")
            set_tier(server, "worker", "tier1")
            created = await plan_tasks(
                session,
                project["id"],
                [
                    {"title": "freeze", "role": "implementer"},
                    {"title": "lease", "role": "implementer"},
                ],
            )
            await claim(session, created[0]["id"], "worker")
            for _ in range(3):
                await run_check(session, created[0]["id"], cwd, passed=False, agent_id="worker")
            await claim(session, created[1]["id"], "worker", lease=30)
            hidden = await invoke(
                session, "claim_next_task", agent_id="worker", project_id=project["id"]
            )
            assert_code(hidden, NO_ELIGIBLE_TASK)
            advance(server, 31)
            revived = await call(
                session, "claim_next_task", agent_id="worker", project_id=project["id"]
            )
            assert revived["task"]["id"] == created[1]["id"]


def test_d14_claim_effects_and_immutable_dispatch_log(tmp_path: Path) -> None:
    asyncio.run(_d14(tmp_path))


async def _d14(tmp_path: Path) -> None:
    db = tmp_path / "swarm.db"
    with start_http_server(db) as server:
        async with http_mcp_session(server.mcp_url) as session:
            project = await create_project(session, "effects")
            donor = await register_donor(session, "worker")
            await _calibrate(session, "worker", donor["secret"], "implementer")
            created = await plan_tasks(
                session,
                project["id"],
                [
                    {"title": "via-next", "role": "implementer"},
                    {"title": "via-claim", "role": "implementer"},
                ],
            )
            before = await call(session, "get_donor", agent_id="worker")
            nxt = await call(
                session, "claim_next_task", agent_id="worker", project_id=project["id"]
            )
            classic = await call(
                session, "claim_task", task_id=created[1]["id"], agent_id="worker"
            )
            assert set(nxt["task"]) == set(classic)
            after = await call(session, "get_donor", agent_id="worker")
            assert after["calls_used"] == before["calls_used"] + 2
            ledger = await call(session, "get_ledger", project_id=project["id"])
            tasks = [row for row in ledger["entries"] if row["kind"] == "task"]
            assert len(tasks) == 2
            assert all(row["units"] == LEDGER_TASK_UNITS for row in tasks)
            assert nxt["candidates"] >= 1
            assert isinstance(nxt["affinity"], int)
            assert isinstance(nxt["dispatch_id"], int)
    conn = sqlite3.connect(db)
    try:
        try:
            conn.execute("UPDATE dispatch_log SET affinity=0")
        except sqlite3.IntegrityError as exc:
            assert "immutable" in str(exc)
        else:
            raise AssertionError("dispatch_log update was not rejected")
        try:
            conn.execute("DELETE FROM dispatch_log")
        except sqlite3.IntegrityError as exc:
            assert "immutable" in str(exc)
        else:
            raise AssertionError("dispatch_log delete was not rejected")
    finally:
        conn.close()


def test_d15_concurrent_claims_take_distinct_tasks(tmp_path: Path) -> None:
    asyncio.run(_d15(tmp_path))


async def _d15(tmp_path: Path) -> None:
    with start_http_server(tmp_path / "swarm.db") as server:
        async with http_mcp_session(server.mcp_url) as session:
            project = await create_project(session, "race")
            donor = await register_donor(session, "worker")
            await _calibrate(session, "worker", donor["secret"], "implementer")
            set_tier(server, "worker", "tier1")
            await plan_tasks(
                session,
                project["id"],
                [{"title": f"t{i}", "role": "implementer", "priority": 1} for i in range(3)],
            )
            project_id = project["id"]
        async with AsyncExitStack() as stack:
            sessions = []
            for _ in range(8):
                read, write, _sid = await stack.enter_async_context(
                    streamable_http_client(server.mcp_url)
                )
                raced = await stack.enter_async_context(ClientSession(read, write))
                await raced.initialize()
                sessions.append(raced)
            results = await asyncio.gather(
                *[
                    raced.call_tool(
                        "claim_next_task",
                        {"agent_id": "worker", "project_id": project_id},
                    )
                    for raced in sessions
                ]
            )
        winners = []
        losers = []
        for result in results:
            if result.isError:
                losers.append(result)
            else:
                winners.append(tool_payload(result))
        assert len(winners) == 3, [tool_text(result)[:160] for result in results]
        assert len(losers) == 5
        for loser in losers:
            assert_code(loser, NO_ELIGIBLE_TASK)
        ids = [row["task"]["id"] for row in winners]
        assert len(set(ids)) == 3
        async with http_mcp_session(server.mcp_url) as session:
            ledger = await call(session, "get_ledger", project_id=project_id)
            assert len([row for row in ledger["entries"] if row["kind"] == "task"]) == 3
            verified = await call(session, "verify_ledger", project_id=project_id)
            assert verified["ok"] is True


def test_d16_preview_matches_the_next_claim(tmp_path: Path) -> None:
    asyncio.run(_d16(tmp_path))


async def _d16(tmp_path: Path) -> None:
    with start_http_server(tmp_path / "swarm.db") as server:
        async with http_mcp_session(server.mcp_url) as session:
            project = await create_project(session, "preview")
            donor = await register_donor(session, "worker")
            await _calibrate(session, "worker", donor["secret"], "implementer")
            created = await plan_tasks(
                session, project["id"], [{"title": "only", "role": "implementer", "priority": 1}]
            )
            preview = http_request(server.base_url, "GET", "/api/routing")
            assert preview.status_code == 200, preview.text[:400]
            body = preview.json()
            donor_row = next(row for row in body["donors"] if row["agent_id"] == "worker")
            assert donor_row["next_dispatch"]["task_id"] == created[0]["id"]
            assert donor_row["next_dispatch"]["code"] is None
            claimed = await call(
                session, "claim_next_task", agent_id="worker", project_id=project["id"]
            )
            assert claimed["task"]["id"] == donor_row["next_dispatch"]["task_id"]
            tool_preview = await call(session, "get_routing", agent_id="worker")
            assert tool_preview["donors"][0]["agent_id"] == "worker"
