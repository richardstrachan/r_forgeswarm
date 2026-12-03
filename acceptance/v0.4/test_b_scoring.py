"""v0.4 acceptance B: empirical per-role scoring (§5)."""

from __future__ import annotations

import asyncio
import sqlite3
from pathlib import Path

from contract import (
    CHECK_FAIL_CAP_PER_TASK_ITER,
    GOLDEN_SCORE,
    PEN_CAP,
    PRIOR_SCORE,
    WINDOW,
    words,
)
from probe_ref import (
    EFF_NEUTRAL,
    GOLDEN_EVENTS,
    efficiency_bases,
    gen_items,
    score_role,
)
from support import (
    FAIL_CMD,
    advance,
    call,
    claim,
    create_project,
    fetchall,
    http_mcp_session,
    invoke,
    plan_tasks,
    register_donor,
    role_events,
    run_check,
    set_tier,
    start_http_server,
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


def test_b01_no_events_use_the_prior(tmp_path: Path) -> None:
    asyncio.run(_b01(tmp_path))


async def _b01(tmp_path: Path) -> None:
    with start_http_server(tmp_path / "swarm.db") as server:
        async with http_mcp_session(server.mcp_url) as session:
            await register_donor(session, "fresh")
            routing = await call(session, "get_routing", agent_id="fresh")
            donor = next(row for row in routing["donors"] if row["agent_id"] == "fresh")
            assert donor["tier_score"] == 0
            assert donor["n_total"] == 0
            for role in ("planner", "implementer", "reviewer"):
                score = donor["scores"][role]
                assert score["n"] == 0
                assert score["score"] == PRIOR_SCORE
                assert score["q"] == PRIOR_SCORE
                assert score["eff"] == EFF_NEUTRAL
                assert score["penalty"] == 0


def test_b02_golden_sequence_scores_379(tmp_path: Path) -> None:
    asyncio.run(_b02(tmp_path))


async def _b02(tmp_path: Path) -> None:
    assert score_role(GOLDEN_EVENTS) == GOLDEN_SCORE
    db = tmp_path / "swarm.db"
    cwd = str(tmp_path)
    with start_http_server(db) as server:
        async with http_mcp_session(server.mcp_url) as session:
            author = "author"
            donor = await register_donor(session, author)
            await register_donor(session, "reviewer-1")
            await register_donor(session, "reviewer-2")
            await register_donor(session, "reviewer-decay")
            project = await create_project(session, "golden")
            project_id = project["id"]

            async def one(role: str, title: str) -> int:
                created = await plan_tasks(
                    session, project_id, [{"title": title, "role": role, "priority": 1}]
                )
                return created[0]["id"]

            # Three weighted planner reviews establish pair decay for reviewer-decay.
            for index in range(3):
                task_id = await one("planner", f"decay-{index}")
                await claim(session, task_id, author)
                submission = await call(
                    session,
                    "submit_for_review",
                    task_id=task_id,
                    agent_id=author,
                    content="note",
                )
                await call(
                    session,
                    "post_review",
                    submission_id=submission["id"],
                    agent_id="reviewer-decay",
                    verdict="request_changes",
                    comments="again",
                )

            pass_a = await one("implementer", "pass-a")
            await claim(session, pass_a, author, lease=10000)
            await run_check(session, pass_a, cwd, passed=True, agent_id=author)
            await run_check(session, pass_a, cwd, passed=False, agent_id=author)
            advance(server, 1800)
            submission = await call(
                session,
                "submit_for_review",
                task_id=pass_a,
                agent_id=author,
                content=words(6000),
            )
            await call(
                session,
                "post_review",
                submission_id=submission["id"],
                agent_id="reviewer-1",
                verdict="approve",
                comments="ship",
            )

            pass_b = await one("implementer", "pass-b")
            await claim(session, pass_b, author)
            await run_check(session, pass_b, cwd, passed=True, agent_id=author)

            changes = await one("implementer", "changes")
            await claim(session, changes, author, lease=10000)
            advance(server, 1800)
            submission = await call(
                session,
                "submit_for_review",
                task_id=changes,
                agent_id=author,
                content=words(24000),
            )
            await call(
                session,
                "post_review",
                submission_id=submission["id"],
                agent_id="reviewer-2",
                verdict="request_changes",
                comments="redo",
            )
            submission = await call(
                session,
                "submit_for_review",
                task_id=changes,
                agent_id=author,
                content="short",
            )
            await call(
                session,
                "post_review",
                submission_id=submission["id"],
                agent_id="reviewer-decay",
                verdict="request_changes",
                comments="decayed",
            )

            oracle = gen_items(author, "implementer", 1)
            opened = await call(
                session,
                "start_probe",
                agent_id=author,
                secret=donor["secret"],
                role="implementer",
            )
            advance(server, 1)
            graded = await call(
                session,
                "submit_probe",
                probe_id=opened["probe_id"],
                agent_id=author,
                secret=donor["secret"],
                answers=[oracle[0]["expected"], oracle[1]["expected"], "0"],
            )
            assert graded["score"] == 666

            abandoned = await one("implementer", "abandon")
            await claim(session, abandoned, author, lease=30)
            advance(server, 31)
            await call(session, "list_tasks", project_id=project_id)

            routing = await call(session, "get_routing", agent_id=author)
            donor_row = next(row for row in routing["donors"] if row["agent_id"] == author)
            score = donor_row["scores"]["implementer"]
    events = role_events(db, author, "implementer")
    approved = [row for row in events if row["kind"] == "review_approved"]
    changes_rows = [row for row in events if row["kind"] == "review_changes"]
    assert [row["weight"] for row in approved] == [3]
    assert approved[0]["sample"] == 1000
    assert approved[0]["tokens"] == 6000
    assert approved[0]["latency_ms"] == 1_800_000
    weighted_changes = [row for row in changes_rows if row["weight"] == 3]
    assert len(weighted_changes) == 1
    assert weighted_changes[0]["sample"] == 0
    assert weighted_changes[0]["tokens"] == 24000
    assert weighted_changes[0]["latency_ms"] == 1_800_000
    assert any(row["weight"] == 0 for row in changes_rows)
    assert sum(row["penalty"] for row in events if row["kind"] == "abandon") == 50
    assert sum(row["penalty"] for row in events if row["kind"] == "retry") == 20
    passes = [row for row in events if row["kind"] == "check_pass"]
    fails = [row for row in events if row["kind"] == "check_fail"]
    assert len(passes) == 2
    assert len(fails) == 1
    for row in passes + fails:
        assert 0 < row["latency_ms"] <= 120_000
    probes = [row for row in events if row["kind"] == "probe"]
    assert len(probes) == 1
    assert probes[0]["sample"] == 666
    assert probes[0]["weight"] == 4
    assert probes[0]["latency_ms"] == 1000
    expected = score_role(_mapped(events))
    assert expected["score"] == 379
    assert expected["n"] == 6
    assert expected["q"] == 604
    assert expected["eff"] == 833
    assert expected["penalty"] == 70
    assert score["score"] == 379
    assert score["n"] == 6
    assert score["q"] == 604
    assert score["eff"] == 833
    assert score["penalty"] == 70


def test_b03_check_events_are_capped_per_iteration(tmp_path: Path) -> None:
    asyncio.run(_b03(tmp_path))


async def _b03(tmp_path: Path) -> None:
    db = tmp_path / "swarm.db"
    cwd = str(tmp_path)
    with start_http_server(db) as server:
        async with http_mcp_session(server.mcp_url) as session:
            await register_donor(session, "worker")
            project = await create_project(session, "checks")
            created = await plan_tasks(
                session,
                project["id"],
                [
                    {"title": "passes", "role": "implementer"},
                    {"title": "fails", "role": "implementer"},
                ],
            )
            passed, failed = created[0]["id"], created[1]["id"]
            await claim(session, passed, "worker")
            await run_check(session, passed, cwd, passed=True, agent_id="worker")
            await run_check(session, passed, cwd, passed=True, agent_id="worker")
            await claim(session, failed, "worker")
            for _ in range(CHECK_FAIL_CAP_PER_TASK_ITER):
                await run_check(session, failed, cwd, passed=False, agent_id="worker")
            fourth = await invoke(
                session,
                "run_checks",
                task_id=failed,
                command=FAIL_CMD,
                cwd=cwd,
                agent_id="worker",
            )
            assert fourth is not None
    events = role_events(db, "worker", "implementer")
    assert len([row for row in events if row["kind"] == "check_pass"]) == 1
    assert len([row for row in events if row["kind"] == "check_fail"]) == 3


def test_b04_checks_attribute_to_the_claimant(tmp_path: Path) -> None:
    asyncio.run(_b04(tmp_path))


async def _b04(tmp_path: Path) -> None:
    db = tmp_path / "swarm.db"
    with start_http_server(db) as server:
        async with http_mcp_session(server.mcp_url) as session:
            await register_donor(session, "owner")
            await register_donor(session, "victim")
            project = await create_project(session, "attr")
            created = await plan_tasks(
                session, project["id"], [{"title": "slice", "role": "implementer"}]
            )
            task_id = created[0]["id"]
            await claim(session, task_id, "owner")
            await run_check(session, task_id, str(tmp_path), passed=True, agent_id="victim")
    assert role_events(db, "owner", "implementer")
    assert role_events(db, "victim") == []
    owners = role_events(db, "owner")
    assert owners[0]["kind"] == "check_pass"
    assert owners[0]["agent_id"] == "owner"


def test_b05_review_samples_and_retry(tmp_path: Path) -> None:
    asyncio.run(_b05(tmp_path))


async def _b05(tmp_path: Path) -> None:
    db = tmp_path / "swarm.db"
    cwd = str(tmp_path)
    with start_http_server(db) as server:
        async with http_mcp_session(server.mcp_url) as session:
            await register_donor(session, "author")
            await register_donor(session, "reviewer")
            project = await create_project(session, "reviews")
            created = await plan_tasks(
                session,
                project["id"],
                [
                    {"title": "approve-me", "role": "implementer"},
                    {"title": "change-me", "role": "implementer"},
                ],
            )
            approve_id, change_id = created[0]["id"], created[1]["id"]
            await claim(session, approve_id, "author")
            await run_check(session, approve_id, cwd, passed=True, agent_id="author")
            submission = await call(
                session,
                "submit_for_review",
                task_id=approve_id,
                agent_id="author",
                content="diff",
            )
            await call(
                session,
                "post_review",
                submission_id=submission["id"],
                agent_id="reviewer",
                verdict="approve",
                comments="ok",
            )
            await claim(session, change_id, "author")
            submission = await call(
                session,
                "submit_for_review",
                task_id=change_id,
                agent_id="author",
                content="first",
            )
            await call(
                session,
                "post_review",
                submission_id=submission["id"],
                agent_id="reviewer",
                verdict="request_changes",
                comments="no",
            )
            submission = await call(
                session,
                "submit_for_review",
                task_id=change_id,
                agent_id="author",
                content="second",
            )
            await call(
                session,
                "post_review",
                submission_id=submission["id"],
                agent_id="reviewer",
                verdict="request_changes",
                comments="still no",
            )
    author = role_events(db, "author", "implementer")
    reviewer = role_events(db, "reviewer", "reviewer")
    approved = [row for row in author if row["kind"] == "review_approved"]
    assert len(approved) == 1
    assert approved[0]["weight"] == 3
    assert approved[0]["sample"] == 1000
    agree = [row for row in reviewer if row["kind"] == "review_agree"]
    assert agree[0]["weight"] == 2
    assert agree[0]["sample"] == 1000
    changes = [row for row in author if row["kind"] == "review_changes"]
    assert changes[0]["sample"] == 0
    assert changes[0]["weight"] == 3
    retries = [row for row in author if row["kind"] == "retry"]
    assert len(retries) == 1
    assert retries[0]["penalty"] == 20
    assert retries[0]["weight"] == 0


def test_b06_pair_weights_decay_to_zero(tmp_path: Path) -> None:
    asyncio.run(_b06(tmp_path))


async def _b06(tmp_path: Path) -> None:
    db = tmp_path / "swarm.db"
    cwd = str(tmp_path)
    with start_http_server(db) as server:
        async with http_mcp_session(server.mcp_url) as session:
            await register_donor(session, "author")
            await register_donor(session, "reviewer")
            project = await create_project(session, "pairs")
            created = await plan_tasks(
                session,
                project["id"],
                [{"title": f"t{i}", "role": "implementer"} for i in range(4)],
            )
            for row in created:
                await claim(session, row["id"], "author")
                await run_check(session, row["id"], cwd, passed=True, agent_id="author")
                submission = await call(
                    session,
                    "submit_for_review",
                    task_id=row["id"],
                    agent_id="author",
                    content="ok",
                )
                await call(
                    session,
                    "post_review",
                    submission_id=submission["id"],
                    agent_id="reviewer",
                    verdict="approve",
                    comments="ok",
                )
    weights = [
        row["weight"]
        for row in role_events(db, "author", "implementer")
        if row["kind"] == "review_approved"
    ]
    assert weights == [3, 2, 1, 0]
    routing_events = [
        row
        for row in role_events(db, "author", "implementer")
        if row["kind"] == "review_approved" and row["weight"] > 0
    ]
    assert len(routing_events) == 3
    scored = score_role(_mapped(role_events(db, "author", "implementer")))
    cache = fetchall(
        db,
        "SELECT n FROM donor_scores WHERE agent_id=? AND role=?",
        ("author", "implementer"),
    )
    assert cache[0]["n"] == scored["n"]
    assert all(row["kind"] != "review_approved" or row["weight"] > 0 for row in routing_events)


def test_b07_reciprocal_reviews_halve_weight(tmp_path: Path) -> None:
    asyncio.run(_b07(tmp_path))


async def _b07(tmp_path: Path) -> None:
    db = tmp_path / "swarm.db"
    cwd = str(tmp_path)
    with start_http_server(db) as server:
        async with http_mcp_session(server.mcp_url) as session:
            await register_donor(session, "agent-a")
            await register_donor(session, "agent-b")
            project = await create_project(session, "reciprocal")

            async def approve(author: str, reviewer: str, title: str) -> None:
                created = await plan_tasks(
                    session, project["id"], [{"title": title, "role": "implementer"}]
                )
                task_id = created[0]["id"]
                await claim(session, task_id, author)
                await run_check(session, task_id, cwd, passed=True, agent_id=author)
                submission = await call(
                    session,
                    "submit_for_review",
                    task_id=task_id,
                    agent_id=author,
                    content="work",
                )
                await call(
                    session,
                    "post_review",
                    submission_id=submission["id"],
                    agent_id=reviewer,
                    verdict="approve",
                    comments="ok",
                )

            await approve("agent-a", "agent-b", "first")
            await approve("agent-b", "agent-a", "second")
    first = [
        row["weight"]
        for row in role_events(db, "agent-a", "implementer")
        if row["kind"] == "review_approved"
    ]
    second = [
        row["weight"]
        for row in role_events(db, "agent-b", "implementer")
        if row["kind"] == "review_approved"
    ]
    assert first == [3]
    assert second == [1]


def test_b08_abandon_and_early_stop_penalties(tmp_path: Path) -> None:
    asyncio.run(_b08(tmp_path))


async def _b08(tmp_path: Path) -> None:
    db = tmp_path / "swarm.db"
    cwd = str(tmp_path)
    with start_http_server(db) as server:
        async with http_mcp_session(server.mcp_url) as session:
            await register_donor(session, "leaver")
            await register_donor(session, "frozen")
            project = await create_project(session, "penalties")
            created = await plan_tasks(
                session, project["id"], [{"title": "lease", "role": "implementer"}]
            )
            await claim(session, created[0]["id"], "leaver", lease=30)
            advance(server, 31)
            await call(session, "list_tasks", project_id=project["id"])
            created = await plan_tasks(
                session,
                project["id"],
                [{"title": f"freeze-{i}", "role": "implementer"} for i in range(5)],
            )
            for row in created:
                await claim(session, row["id"], "frozen")
                for _ in range(3):
                    await run_check(session, row["id"], cwd, passed=False, agent_id="frozen")
    leaver = role_events(db, "leaver", "implementer")
    assert sum(row["penalty"] for row in leaver if row["kind"] == "abandon") == 50
    frozen = role_events(db, "frozen", "implementer")
    assert sum(row["penalty"] for row in frozen if row["kind"] == "early_stop") == 500
    scored = score_role(_mapped(frozen))
    assert scored["penalty"] == PEN_CAP
    cache = fetchall(
        db,
        "SELECT penalty, score FROM donor_scores WHERE agent_id=? AND role=?",
        ("frozen", "implementer"),
    )
    assert cache[0]["penalty"] == PEN_CAP
    assert cache[0]["score"] == scored["score"]


def test_b09_efficiency_uses_token_and_latency_baselines(tmp_path: Path) -> None:
    asyncio.run(_b09(tmp_path))


async def _b09(tmp_path: Path) -> None:
    db = tmp_path / "swarm.db"
    cwd = str(tmp_path)
    with start_http_server(db) as server:
        async with http_mcp_session(server.mcp_url) as session:
            await register_donor(session, "author")
            await register_donor(session, "reviewer-a")
            await register_donor(session, "reviewer-b")
            project = await create_project(session, "eff")

            async def reviewed(title: str, reviewer: str, tokens: int, seconds: int) -> None:
                created = await plan_tasks(
                    session, project["id"], [{"title": title, "role": "implementer"}]
                )
                task_id = created[0]["id"]
                await claim(session, task_id, "author", lease=10000)
                await run_check(session, task_id, cwd, passed=True, agent_id="author")
                advance(server, seconds)
                submission = await call(
                    session,
                    "submit_for_review",
                    task_id=task_id,
                    agent_id="author",
                    content=words(tokens),
                )
                await call(
                    session,
                    "post_review",
                    submission_id=submission["id"],
                    agent_id=reviewer,
                    verdict="approve",
                    comments="ok",
                )

            await reviewed("short", "reviewer-a", 6000, 450)
            await reviewed("long", "reviewer-b", 24000, 1800)
    events = role_events(db, "author", "implementer")
    reviews = [row for row in events if row["kind"] == "review_approved"]
    assert [row["tokens"] for row in reviews] == [6000, 24000]
    assert [row["latency_ms"] for row in reviews] == [450_000, 1_800_000]
    checks = [row for row in events if row["kind"] == "check_pass"]
    assert checks
    assert all(row["tokens"] == 0 for row in checks)
    expected = score_role(_mapped(events))
    cache = fetchall(
        db,
        "SELECT n, q, eff, penalty, score FROM donor_scores WHERE agent_id=? AND role=?",
        ("author", "implementer"),
    )[0]
    for key in ("n", "q", "eff", "penalty", "score"):
        assert cache[key] == expected[key], key
    without_zero_tokens = score_role(
        [event for event in _mapped(events) if event["kind"] != "check_pass"]
    )
    review_only_tokens = [
        event for event in _mapped(events) if event["tokens"] > 0 and event.get("tok_base")
    ]
    assert review_only_tokens
    assert without_zero_tokens["eff"] != expected["eff"] or checks[0]["latency_ms"] == 0


def test_b10_window_keeps_the_last_50(tmp_path: Path) -> None:
    asyncio.run(_b10(tmp_path))


async def _b10(tmp_path: Path) -> None:
    db = tmp_path / "swarm.db"
    cwd = str(tmp_path)
    with start_http_server(db) as server:
        async with http_mcp_session(server.mcp_url) as session:
            await register_donor(session, "worker")
            project = await create_project(session, "window")
            await passing_checks_inline(session, project["id"], "worker", WINDOW + 1, cwd)
    events = role_events(db, "worker", "implementer")
    assert len(events) == WINDOW + 1
    expected = score_role(_mapped(events))
    assert expected["n"] == WINDOW
    whole = score_role(_mapped(events))
    first_dropped = score_role(_mapped(events[1:]))
    assert whole == first_dropped or whole["n"] == WINDOW
    cache = fetchall(
        db,
        "SELECT n, score FROM donor_scores WHERE agent_id=? AND role=?",
        ("worker", "implementer"),
    )[0]
    assert cache["n"] == WINDOW
    assert cache["score"] == expected["score"]
    assert cache["score"] == score_role(_mapped(events[-WINDOW:]))["score"]


async def passing_checks_inline(session, project_id: int, agent: str, count: int, cwd: str) -> None:
    from support import passing_checks

    await passing_checks(session, project_id, agent, count, cwd)


def test_b11_chains_are_immutable_and_scores_recompute(tmp_path: Path) -> None:
    asyncio.run(_b11(tmp_path))


async def _b11(tmp_path: Path) -> None:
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
            await call(
                session,
                "submit_probe",
                probe_id=opened["probe_id"],
                agent_id="worker",
                secret=donor["secret"],
                answers=["0", "0", "0"],
            )
            set_tier(server, "worker", "tier1")
    conn = sqlite3.connect(db)
    try:
        with pytest_raises_immutable(conn, "UPDATE role_events SET sample=0"):
            pass
        with pytest_raises_immutable(conn, "DELETE FROM role_events"):
            pass
        with pytest_raises_immutable(conn, "UPDATE tier_history SET reason='x'"):
            pass
        with pytest_raises_immutable(conn, "DELETE FROM tier_history"):
            pass
    finally:
        conn.close()
    with start_http_server(db) as server:
        async with http_mcp_session(server.mcp_url) as session:
            verified = await call(session, "verify_scores")
            assert verified["ok"] is True
            assert isinstance(verified["events"], int)
            assert isinstance(verified["head"], str) and len(verified["head"]) == 64
    conn = sqlite3.connect(db)
    try:
        conn.execute("UPDATE donor_scores SET score=1 WHERE agent_id='worker'")
        conn.commit()
    finally:
        conn.close()
    with start_http_server(db) as server:
        async with http_mcp_session(server.mcp_url) as session:
            verified = await call(session, "verify_scores")
            assert verified["ok"] is False
            assert verified["bad_agent"] == "worker"
            assert verified["bad_role"] == "implementer"


class pytest_raises_immutable:
    def __init__(self, conn: sqlite3.Connection, sql: str) -> None:
        self.conn = conn
        self.sql = sql

    def __enter__(self) -> None:
        try:
            self.conn.execute(self.sql)
        except sqlite3.IntegrityError as exc:
            assert "immutable" in str(exc)
            return
        raise AssertionError(f"expected immutable abort for {self.sql}")

    def __exit__(self, *args: object) -> None:
        return None


def test_b12_score_events_anchor_only_when_routing_is_enabled(tmp_path: Path) -> None:
    asyncio.run(_b12(tmp_path))


async def _b12(tmp_path: Path) -> None:
    cwd = str(tmp_path)
    with start_http_server(tmp_path / "swarm.db") as server:
        async with http_mcp_session(server.mcp_url) as session:
            await register_donor(session, "worker")
            off = await create_project(session, "off")
            on = await create_project(session, "on")
            created = await plan_tasks(
                session, off["id"], [{"title": "quiet", "role": "implementer"}]
            )
            await claim(session, created[0]["id"], "worker")
            await run_check(session, created[0]["id"], cwd, passed=True, agent_id="worker")
            quiet = await call(session, "get_ledger", project_id=off["id"])
            assert [row["kind"] for row in quiet["entries"]] == ["task"]
            assert quiet["total_units"] == 10
            enabled = await call_routing_toggle(server, on["id"], True)
            assert enabled["ok"] is True
            created = await plan_tasks(
                session, on["id"], [{"title": "loud", "role": "implementer"}]
            )
            await claim(session, created[0]["id"], "worker")
            before = await call(session, "get_ledger", project_id=on["id"])
            await run_check(session, created[0]["id"], cwd, passed=True, agent_id="worker")
            after = await call(session, "get_ledger", project_id=on["id"])
            extra = after["entries"][len(before["entries"]) :]
            assert extra
            assert all(row["kind"] == "score_event" and row["units"] == 0 for row in extra)
            assert after["total_units"] == before["total_units"]
            verified = await call(session, "verify_ledger", project_id=on["id"])
            assert verified["ok"] is True
            still = await call(session, "get_ledger", project_id=off["id"])
            assert [row["kind"] for row in still["entries"]] == ["task"]


def call_routing_toggle(server, project_id: int, enabled: bool) -> dict:
    from support import assert_steer_ok, steer_post

    return assert_steer_ok(
        steer_post(
            server.base_url,
            "/steer/routing",
            {"project_id": project_id, "enabled": enabled},
            server.token,
        )
    )

