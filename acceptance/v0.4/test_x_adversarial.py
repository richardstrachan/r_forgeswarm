"""v0.4 acceptance X: adversarial cases (§11)."""

from __future__ import annotations

import asyncio
import math
import shutil
import sqlite3
from contextlib import AsyncExitStack
from datetime import datetime
from pathlib import Path

from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client

from contract import (
    COOLDOWN_SECONDS,
    PEN_CAP,
    PROBE_CLOSED,
    chain_hash,
)
from probe_ref import efficiency_bases, gen_items, score_role
from support import (
    advance,
    assert_code,
    assert_text,
    call,
    claim,
    create_project,
    fetchall,
    http_mcp_session,
    invoke,
    plan_tasks,
    register_donor,
    run_check,
    set_tier,
    start_http_server,
    tool_payload,
)


def _mapped(rows: list[dict]) -> list[dict]:
    mapped = []
    for row in rows:
        tok_base, lat_base = efficiency_bases(row["kind"])
        mapped.append(
            {
                "kind": row["kind"],
                "sample": row["sample"],
                "weight": row["weight"],
                "penalty": row["penalty"],
                "tokens": row["tokens"],
                "latency_ms": row["latency_ms"],
                "tok_base": tok_base,
                "lat_base": lat_base,
            }
        )
    return mapped


async def _approve(session, project_id, author, reviewer, cwd, title) -> None:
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


async def _calibrate(session, agent_id, secret, role="implementer") -> None:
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


def test_x01_collusion_ring_cannot_buy_tier2(tmp_path: Path) -> None:
    asyncio.run(_x01(tmp_path))


async def _x01(tmp_path: Path) -> None:
    db = tmp_path / "swarm.db"
    cwd = str(tmp_path)
    with start_http_server(db) as server:
        async with http_mcp_session(server.mcp_url) as session:
            await register_donor(session, "agent-a")
            await register_donor(session, "agent-b")
            project = await create_project(session, "ring")
            for index in range(10):
                await _approve(session, project["id"], "agent-a", "agent-b", cwd, f"ab-{index}")
                await _approve(session, project["id"], "agent-b", "agent-a", cwd, f"ba-{index}")
            routing = await call(session, "get_routing")
    for agent in ("agent-a", "agent-b"):
        weights = [
            row["weight"]
            for row in fetchall(
                db,
                "SELECT weight FROM role_events WHERE agent_id=? AND kind='review_approved' "
                "ORDER BY id",
                (agent,),
            )
        ]
        if agent == "agent-a":
            assert weights[:4] == [3, 1, 0, 0]
        else:
            assert weights[:3] == [1, 1, 0]
        assert weights[-1] == 0
        assert sum(1 for weight in weights if weight > 0) <= 3
        distinct = fetchall(
            db,
            "SELECT COUNT(DISTINCT counterparty) AS n FROM role_events "
            "WHERE agent_id=? AND kind='review_approved' AND weight>0",
            (agent,),
        )[0]["n"]
        assert distinct < 3
        review_only = [
            row
            for row in fetchall(
                db, "SELECT * FROM role_events WHERE agent_id=? ORDER BY id", (agent,)
            )
            if row["kind"].startswith("review_")
        ]
        per_role: dict[str, list[dict]] = {}
        for row in review_only:
            per_role.setdefault(row["role"], []).append(row)
        scores = {role: score_role(_mapped(rows)) for role, rows in per_role.items()}
        total = sum(row["n"] for row in scores.values())
        tier = 0 if total == 0 else sum(row["score"] * row["n"] for row in scores.values()) // total
        assert tier < 700
        donor = next(row for row in routing["donors"] if row["agent_id"] == agent)
        assert donor["tier"] != "tier2"


def test_x02_distinct_ids_still_decay_self_review_rejected(tmp_path: Path) -> None:
    asyncio.run(_x02(tmp_path))


async def _x02(tmp_path: Path) -> None:
    db = tmp_path / "swarm.db"
    cwd = str(tmp_path)
    with start_http_server(db) as server:
        async with http_mcp_session(server.mcp_url) as session:
            await register_donor(session, "author")
            await register_donor(session, "sock")
            project = await create_project(session, "sock")
            created = await plan_tasks(
                session, project["id"], [{"title": "self", "role": "implementer"}]
            )
            await claim(session, created[0]["id"], "author")
            submission = await call(
                session,
                "submit_for_review",
                task_id=created[0]["id"],
                agent_id="author",
                content="mine",
            )
            denied = await invoke(
                session,
                "post_review",
                submission_id=submission["id"],
                agent_id="author",
                verdict="approve",
                comments="no",
            )
            assert_text(denied, "Self-review is not allowed")
            for index in range(4):
                await _approve(session, project["id"], "author", "sock", cwd, f"sock-{index}")
    weights = [
        row["weight"]
        for row in fetchall(
            db,
            "SELECT weight FROM role_events WHERE agent_id=? AND kind='review_approved' ORDER BY id",
            ("author",),
        )
    ]
    assert weights == [3, 2, 1, 0]


def test_x03_tier_flapping_respects_cooldown(tmp_path: Path) -> None:
    asyncio.run(_x03(tmp_path))


async def _x03(tmp_path: Path) -> None:
    cwd = str(tmp_path)
    db = tmp_path / "swarm.db"
    with start_http_server(db) as server:
        async with http_mcp_session(server.mcp_url) as session:
            donor = await register_donor(session, "flap")
            project = await create_project(session, "flap")
            await _calibrate(session, "flap", donor["secret"])
            elapsed = 0
            for index in range(25):
                created = await plan_tasks(
                    session, project["id"], [{"title": f"high-{index}", "role": "implementer"}]
                )
                await claim(session, created[0]["id"], "flap")
                await run_check(session, created[0]["id"], cwd, passed=True, agent_id="flap")
                advance(server, 600)
                elapsed += 600
            for index in range(25):
                created = await plan_tasks(
                    session, project["id"], [{"title": f"low-{index}", "role": "implementer"}]
                )
                await claim(session, created[0]["id"], "flap")
                await run_check(session, created[0]["id"], cwd, passed=False, agent_id="flap")
                advance(server, 600)
                elapsed += 600
    history = fetchall(db, "SELECT created_at FROM tier_history WHERE agent_id=? ORDER BY id", ("flap",))
    stamps = [datetime.fromisoformat(row["created_at"]) for row in history]
    for earlier, later in zip(stamps, stamps[1:]):
        assert (later - earlier).total_seconds() >= COOLDOWN_SECONDS
    assert len(history) <= math.ceil(elapsed / COOLDOWN_SECONDS) + 1
    assert len(history) >= 1


def test_x04_pin_survives_failures_until_a_proposal(tmp_path: Path) -> None:
    asyncio.run(_x04(tmp_path))


async def _x04(tmp_path: Path) -> None:
    db = tmp_path / "swarm.db"
    cwd = str(tmp_path)
    with start_http_server(db) as server:
        async with http_mcp_session(server.mcp_url) as session:
            project = await create_project(session, "override")
            donor = await register_donor(session, "worker")
            body = set_tier(server, "worker", "tier2")
            steward_pin = body["pin_id"]
            created = await plan_tasks(
                session,
                project["id"],
                [{"title": f"bad-{i}", "role": "implementer"} for i in range(14)],
            )
            for row in created:
                await claim(session, row["id"], "worker")
                for _ in range(3):
                    await run_check(session, row["id"], cwd, passed=False, agent_id="worker")
            for _ in range(5):
                await call(session, "evaluate_tiers", agent_id="worker")
            assert (await call(session, "get_donor", agent_id="worker"))["tier"] == "tier2"
            proposal = await call(
                session,
                "create_proposal",
                project_id=project["id"],
                agent_id="worker",
                kind="set_tier",
                payload={"agent_id": "worker", "tier": "tier0"},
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
                "SELECT id, source, released_at FROM tier_pins WHERE agent_id=? ORDER BY id",
                ("worker",),
            )
            old = next(row for row in pins if row["id"] == steward_pin)
            assert old["released_at"] is not None
            assert pins[-1]["source"] == "proposal"
            assert pins[-1]["released_at"] is None
            assert (await call(session, "get_donor", agent_id="worker"))["tier"] == "tier0"


def test_x05_probe_answers_do_not_replay(tmp_path: Path) -> None:
    asyncio.run(_x05(tmp_path))


async def _x05(tmp_path: Path) -> None:
    with start_http_server(tmp_path / "swarm.db") as server:
        async with http_mcp_session(server.mcp_url) as session:
            first = await register_donor(session, "alpha")
            second = await register_donor(session, "beta")
            opened = await call(
                session,
                "start_probe",
                agent_id="alpha",
                secret=first["secret"],
                role="implementer",
            )
            oracle = gen_items("alpha", "implementer", 1)
            answers = [item["expected"] for item in oracle]
            perfect = await call(
                session,
                "submit_probe",
                probe_id=opened["probe_id"],
                agent_id="alpha",
                secret=first["secret"],
                answers=answers,
            )
            assert perfect["score"] == 1000
            advance(server, 600)
            again = await call(
                session,
                "start_probe",
                agent_id="alpha",
                secret=first["secret"],
                role="implementer",
            )
            replay = await call(
                session,
                "submit_probe",
                probe_id=again["probe_id"],
                agent_id="alpha",
                secret=first["secret"],
                answers=answers,
            )
            assert replay["score"] != 1000
            other = await call(
                session,
                "start_probe",
                agent_id="beta",
                secret=second["secret"],
                role="implementer",
            )
            stolen = await call(
                session,
                "submit_probe",
                probe_id=other["probe_id"],
                agent_id="beta",
                secret=second["secret"],
                answers=answers,
            )
            assert stolen["score"] != 1000


def test_x06_concurrent_probe_submit_grades_once(tmp_path: Path) -> None:
    asyncio.run(_x06(tmp_path))


async def _x06(tmp_path: Path) -> None:
    db = tmp_path / "swarm.db"
    with start_http_server(db) as server:
        async with http_mcp_session(server.mcp_url) as session:
            donor = await register_donor(session, "worker")
            opened = await call(
                session,
                "start_probe",
                agent_id="worker",
                secret=donor["secret"],
                role="implementer",
            )
            oracle = gen_items("worker", "implementer", 1)
            answers = [item["expected"] for item in oracle]
            probe_id = opened["probe_id"]
            secret = donor["secret"]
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
                        "submit_probe",
                        {
                            "probe_id": probe_id,
                            "agent_id": "worker",
                            "secret": secret,
                            "answers": answers,
                        },
                    )
                    for raced in sessions
                ]
            )
        graded = [tool_payload(result) for result in results if not result.isError]
        closed = [result for result in results if result.isError]
        assert len(graded) == 1, results
        assert graded[0]["status"] == "graded"
        assert len(closed) == 7
        for result in closed:
            assert_code(result, PROBE_CLOSED)
        events = fetchall(
            db, "SELECT * FROM role_events WHERE agent_id=? AND kind='probe'", ("worker",)
        )
        assert len(events) == 1


def test_x07_concurrent_evaluate_promotes_once(tmp_path: Path) -> None:
    asyncio.run(_x07(tmp_path))


async def _x07(tmp_path: Path) -> None:
    db = tmp_path / "swarm.db"
    cwd = str(tmp_path)
    with start_http_server(db) as server:
        async with http_mcp_session(server.mcp_url) as session:
            donor = await register_donor(session, "worker")
            for name in ("rev-a", "rev-b", "rev-c"):
                await register_donor(session, name)
            project = await create_project(session, "once")
            await _calibrate(session, "worker", donor["secret"])
            from support import passing_checks

            await passing_checks(session, project["id"], "worker", 29, cwd)
            for name in ("rev-a", "rev-b", "rev-c"):
                await _approve(session, project["id"], "worker", name, cwd, f"r-{name}")
            assert len(fetchall(db, "SELECT id FROM tier_history WHERE agent_id=?", ("worker",))) == 1
            advance(server, COOLDOWN_SECONDS)
        async with AsyncExitStack() as stack:
            sessions = []
            for _ in range(8):
                read, write, _sid = await stack.enter_async_context(
                    streamable_http_client(server.mcp_url)
                )
                raced = await stack.enter_async_context(ClientSession(read, write))
                await raced.initialize()
                sessions.append(raced)
            await asyncio.gather(
                *[raced.call_tool("evaluate_tiers", {"agent_id": "worker"}) for raced in sessions]
            )
        rows = fetchall(
            db,
            "SELECT from_tier, to_tier FROM tier_history WHERE agent_id=? ORDER BY id",
            ("worker",),
        )
        assert rows == [
            {"from_tier": "tier0", "to_tier": "tier1"},
            {"from_tier": "tier1", "to_tier": "tier2"},
        ]


def test_x08_tamper_aborts_and_breaks_verification(tmp_path: Path) -> None:
    asyncio.run(_x08(tmp_path))


async def _x08(tmp_path: Path) -> None:
    db = tmp_path / "swarm.db"
    with start_http_server(db) as server:
        async with http_mcp_session(server.mcp_url) as session:
            donor = await register_donor(session, "worker")
            opened = await call(
                session, "start_probe", agent_id="worker", secret=donor["secret"], role="planner"
            )
            await call(
                session,
                "submit_probe",
                probe_id=opened["probe_id"],
                agent_id="worker",
                secret=donor["secret"],
                answers=["0", "0", "0"],
            )
            opened = await call(
                session,
                "start_probe",
                agent_id="worker",
                secret=donor["secret"],
                role="implementer",
            )
            await call(
                session,
                "submit_probe",
                probe_id=opened["probe_id"],
                agent_id="worker",
                secret=donor["secret"],
                answers=["0", "0", "0"],
            )
    conn = sqlite3.connect(db)
    try:
        try:
            conn.execute("UPDATE role_events SET sample=1")
        except sqlite3.IntegrityError as exc:
            assert "immutable" in str(exc)
        else:
            raise AssertionError("role_events accepted an update")
    finally:
        conn.close()
    copied = tmp_path / "copied.db"
    shutil.copy(db, copied)
    conn = sqlite3.connect(copied)
    try:
        conn.execute("DROP TRIGGER IF EXISTS role_events_no_update")
        row = conn.execute("SELECT * FROM role_events ORDER BY id DESC LIMIT 1").fetchone()
        columns = [item[1] for item in conn.execute("PRAGMA table_info(role_events)")]
        record = dict(zip(columns, row))
        record["sample"] = int(record["sample"]) + 1
        body = {
            "seq": record["id"],
            "agent_id": record["agent_id"],
            "role": record["role"],
            "project_id": record["project_id"],
            "kind": record["kind"],
            "source_kind": record["source_kind"],
            "source_id": record["source_id"],
            "sample": record["sample"],
            "weight": record["weight"],
            "penalty": record["penalty"],
            "tokens": record["tokens"],
            "latency_ms": record["latency_ms"],
            "counterparty": record["counterparty"],
            "prev_hash": record["prev_hash"],
            "created_at": record["created_at"],
        }
        digest = chain_hash(record["prev_hash"], body)
        conn.execute(
            "UPDATE role_events SET sample=?, entry_hash=? WHERE id=?",
            (record["sample"], digest, record["id"]),
        )
        conn.commit()
    finally:
        conn.close()
    with start_http_server(copied) as server:
        async with http_mcp_session(server.mcp_url) as session:
            verified = await call(session, "verify_scores")
            assert verified["ok"] is False


def test_x09_spoofed_checks_and_foreign_submit(tmp_path: Path) -> None:
    asyncio.run(_x09(tmp_path))


async def _x09(tmp_path: Path) -> None:
    db = tmp_path / "swarm.db"
    cwd = str(tmp_path)
    with start_http_server(db) as server:
        async with http_mcp_session(server.mcp_url) as session:
            await register_donor(session, "owner")
            project = await create_project(session, "spoof")
            created = await plan_tasks(
                session,
                project["id"],
                [
                    {"title": "open", "role": "implementer"},
                    {"title": "held", "role": "implementer"},
                ],
            )
            await run_check(session, created[0]["id"], cwd, passed=True, agent_id="victim")
            await claim(session, created[1]["id"], "owner")
            submission = await invoke(
                session,
                "submit_for_review",
                task_id=created[1]["id"],
                agent_id="victim",
                content="stolen",
            )
            assert_text(submission, f"Task {created[1]['id']} is claimed by owner, not victim.")
    events = fetchall(db, "SELECT * FROM role_events")
    assert events == []


def test_x10_abandon_penalty_lowers_affinity(tmp_path: Path) -> None:
    asyncio.run(_x10(tmp_path))


async def _x10(tmp_path: Path) -> None:
    db = tmp_path / "swarm.db"
    with start_http_server(db) as server:
        async with http_mcp_session(server.mcp_url) as session:
            penalized = await register_donor(session, "penalized")
            clean = await register_donor(session, "clean")
            project = await create_project(session, "affinity")
            await _calibrate(session, "penalized", penalized["secret"])
            await _calibrate(session, "clean", clean["secret"])
            set_tier(server, "penalized", "tier1", pin_ttl_seconds=0)
            for index in range(4):
                created = await plan_tasks(
                    session, project["id"], [{"title": f"lease-{index}", "role": "implementer"}]
                )
                await call(
                    session,
                    "claim_next_task",
                    agent_id="penalized",
                    project_id=project["id"],
                )
                advance(server, 31)
                await call(session, "list_tasks", project_id=project["id"])
                assert created[0]["id"]
            penalty = fetchall(
                db,
                "SELECT penalty FROM donor_scores WHERE agent_id=? AND role='implementer'",
                ("penalized",),
            )[0]["penalty"]
            assert penalty == 200
            assert penalty <= PEN_CAP
            await plan_tasks(
                session,
                project["id"],
                [
                    {"title": "left", "role": "implementer", "priority": 1},
                    {"title": "right", "role": "implementer", "priority": 1},
                ],
            )
            clean_claim = await call(
                session, "claim_next_task", agent_id="clean", project_id=project["id"]
            )
            penalized_claim = await call(
                session, "claim_next_task", agent_id="penalized", project_id=project["id"]
            )
            assert clean_claim["affinity"] > penalized_claim["affinity"]

