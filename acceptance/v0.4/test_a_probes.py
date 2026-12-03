"""v0.4 acceptance A: zero-trust probes (§4)."""

from __future__ import annotations

import asyncio
from datetime import datetime
from pathlib import Path

from contract import (
    AGENT_UNKNOWN,
    GOLDEN_IMPLEMENTER_ATTEMPT2,
    GOLDEN_IMPLEMENTER_EXPECTED,
    GOLDEN_PLANNER_ATTEMPT2,
    GOLDEN_PLANNER_EXPECTED,
    GOLDEN_REVIEWER_ATTEMPT2,
    GOLDEN_REVIEWER_EXPECTED,
    PROBE_ACTIVE,
    PROBE_ANSWER_INVALID,
    PROBE_ANSWER_MAX_BYTES,
    PROBE_CLOSED,
    PROBE_COOLDOWN,
    PROBE_EXPIRED,
    PROBE_LIMIT,
    PROBE_PROMPT_MAX_TOKENS,
    PROBE_TIMEOUT_SECONDS,
    ROLE_INVALID,
    UNAUTHORIZED,
    count_tokens,
)
from probe_ref import gen_items, grade, item_scores
from support import (
    advance,
    assert_code,
    call,
    create_project,
    http_mcp_session,
    invoke,
    register_donor,
    role_events,
    start_http_server,
)


def test_a01_start_probe_unknown_agent(tmp_path: Path) -> None:
    asyncio.run(_a01(tmp_path))


async def _a01(tmp_path: Path) -> None:
    with start_http_server(tmp_path / "swarm.db") as server:
        async with http_mcp_session(server.mcp_url) as session:
            result = await invoke(
                session,
                "start_probe",
                agent_id="missing",
                secret="0" * 64,
                role="implementer",
            )
            assert_code(result, AGENT_UNKNOWN)


def test_a02_wrong_secret_on_start_and_submit(tmp_path: Path) -> None:
    asyncio.run(_a02(tmp_path))


async def _a02(tmp_path: Path) -> None:
    db = tmp_path / "swarm.db"
    with start_http_server(db) as server:
        async with http_mcp_session(server.mcp_url) as session:
            donor = await register_donor(session, "probe-a")
            started = await invoke(
                session,
                "start_probe",
                agent_id="probe-a",
                secret="f" * 64,
                role="implementer",
            )
            assert_code(started, UNAUTHORIZED)
            opened = await call(
                session,
                "start_probe",
                agent_id="probe-a",
                secret=donor["secret"],
                role="implementer",
            )
            before = await call(session, "get_probe", probe_id=opened["probe_id"])
            rejected = await invoke(
                session,
                "submit_probe",
                probe_id=opened["probe_id"],
                agent_id="probe-a",
                secret="f" * 64,
                answers=["0", "0", "0"],
            )
            assert_code(rejected, UNAUTHORIZED)
            after = await call(session, "get_probe", probe_id=opened["probe_id"])
            assert after["status"] == before["status"] == "open"
            assert after["score"] is None


def test_a03_role_invalid_precedes_unknown_agent(tmp_path: Path) -> None:
    asyncio.run(_a03(tmp_path))


async def _a03(tmp_path: Path) -> None:
    with start_http_server(tmp_path / "swarm.db") as server:
        async with http_mcp_session(server.mcp_url) as session:
            donor = await register_donor(session, "probe-a")
            bad = await invoke(
                session,
                "start_probe",
                agent_id="probe-a",
                secret=donor["secret"],
                role="qa",
            )
            assert_code(bad, ROLE_INVALID)
            both = await invoke(
                session,
                "start_probe",
                agent_id="nobody",
                secret=donor["secret"],
                role="qa",
            )
            assert_code(both, ROLE_INVALID)


def test_a04_implementer_golden_prompts_hide_expected(tmp_path: Path) -> None:
    asyncio.run(_a04(tmp_path))


async def _a04(tmp_path: Path) -> None:
    oracle = gen_items("probe-golden", "implementer", 1)
    assert tuple(item["expected"] for item in oracle) == GOLDEN_IMPLEMENTER_EXPECTED
    with start_http_server(tmp_path / "swarm.db") as server:
        async with http_mcp_session(server.mcp_url) as session:
            donor = await register_donor(session, "probe-golden")
            opened = await call(
                session,
                "start_probe",
                agent_id="probe-golden",
                secret=donor["secret"],
                role="implementer",
            )
            assert "expected" not in opened
            prompts = [item["prompt"] for item in opened["items"]]
            assert prompts == [item["prompt"] for item in oracle]
            view = await call(session, "get_probe", probe_id=opened["probe_id"])
            created = datetime.fromisoformat(view["created_at"])
            deadline = datetime.fromisoformat(opened["deadline_at"])
            assert (deadline - created).total_seconds() == PROBE_TIMEOUT_SECONDS
            assert opened["max_answer_bytes"] == PROBE_ANSWER_MAX_BYTES
            assert opened["attempt"] == 1
            assert opened["role"] == "implementer"


def test_a05_planner_and_reviewer_golden_prompts(tmp_path: Path) -> None:
    asyncio.run(_a05(tmp_path))


async def _a05(tmp_path: Path) -> None:
    for role, expected in (
        ("planner", GOLDEN_PLANNER_EXPECTED),
        ("reviewer", GOLDEN_REVIEWER_EXPECTED),
    ):
        oracle = gen_items("probe-golden", role, 1)
        assert tuple(item["expected"] for item in oracle) == expected
    with start_http_server(tmp_path / "swarm.db") as server:
        async with http_mcp_session(server.mcp_url) as session:
            donor = await register_donor(session, "probe-golden")
            for role in ("planner", "reviewer"):
                opened = await call(
                    session,
                    "start_probe",
                    agent_id="probe-golden",
                    secret=donor["secret"],
                    role=role,
                )
                oracle = gen_items("probe-golden", role, 1)
                assert [item["prompt"] for item in opened["items"]] == [
                    item["prompt"] for item in oracle
                ]
                assert "expected" not in opened
                advance(server, PROBE_TIMEOUT_SECONDS + 1)
                expired = await invoke(
                    session,
                    "submit_probe",
                    probe_id=opened["probe_id"],
                    agent_id="probe-golden",
                    secret=donor["secret"],
                    answers=["0", "0", "0"],
                )
                assert_code(expired, PROBE_EXPIRED)
                advance(server, 600)


def test_a06_perfect_implementer_calibrates(tmp_path: Path) -> None:
    asyncio.run(_a06(tmp_path))


async def _a06(tmp_path: Path) -> None:
    db = tmp_path / "swarm.db"
    oracle = gen_items("probe-golden", "implementer", 1)
    answers = [item["expected"] for item in oracle]
    with start_http_server(db) as server:
        async with http_mcp_session(server.mcp_url) as session:
            donor = await register_donor(session, "probe-golden")
            opened = await call(
                session,
                "start_probe",
                agent_id="probe-golden",
                secret=donor["secret"],
                role="implementer",
            )
            graded = await call(
                session,
                "submit_probe",
                probe_id=opened["probe_id"],
                agent_id="probe-golden",
                secret=donor["secret"],
                answers=answers,
            )
            assert graded["score"] == 1000
            assert graded["passed"] is True
            assert graded["calibrated"] is True
            assert graded["item_scores"] == [1000, 1000, 1000]
            assert graded["status"] == "graded"
    events = role_events(db, "probe-golden", "implementer")
    probes = [row for row in events if row["kind"] == "probe"]
    assert len(probes) == 1
    assert probes[0]["sample"] == 1000
    assert probes[0]["weight"] == 4


def test_a07_partial_grades_match_golden(tmp_path: Path) -> None:
    asyncio.run(_a07(tmp_path))


async def _a07(tmp_path: Path) -> None:
    impl = gen_items("probe-golden", "implementer", 1)
    impl_answers = [impl[0]["expected"], "0", "0"]
    assert item_scores("implementer", impl, impl_answers) == [1000, 0, 0]
    assert grade("implementer", impl, impl_answers) == 333
    rev = gen_items("probe-golden", "reviewer", 1)
    rev_answers = ["1,2", "1,5", "7"]
    assert item_scores("reviewer", rev, rev_answers) == [500, 666, 0]
    assert grade("reviewer", rev, rev_answers) == 388
    with start_http_server(tmp_path / "swarm.db") as server:
        async with http_mcp_session(server.mcp_url) as session:
            donor = await register_donor(session, "probe-golden")
            opened = await call(
                session,
                "start_probe",
                agent_id="probe-golden",
                secret=donor["secret"],
                role="implementer",
            )
            graded = await call(
                session,
                "submit_probe",
                probe_id=opened["probe_id"],
                agent_id="probe-golden",
                secret=donor["secret"],
                answers=impl_answers,
            )
            assert graded["score"] == 333
            assert graded["passed"] is False
            assert graded["calibrated"] is False
            advance(server, 600)
            opened = await call(
                session,
                "start_probe",
                agent_id="probe-golden",
                secret=donor["secret"],
                role="reviewer",
            )
            graded = await call(
                session,
                "submit_probe",
                probe_id=opened["probe_id"],
                agent_id="probe-golden",
                secret=donor["secret"],
                answers=rev_answers,
            )
            assert graded["item_scores"] == [500, 666, 0]
            assert graded["score"] == 388
            assert graded["passed"] is False


def test_a08_planner_partial_credit_and_garbage(tmp_path: Path) -> None:
    asyncio.run(_a08(tmp_path))


async def _a08(tmp_path: Path) -> None:
    oracle = gen_items("probe-golden", "planner", 1)
    # Item 2 edges are alpha->charlie and bravo->delta. This order honors both
    # edges and is not the lexicographic minimum.
    valid = "bravo,alpha,delta,charlie,echo,foxtrot"
    assert item_scores("planner", oracle, ["nope", "nope", valid])[2] == 500
    assert item_scores("planner", oracle, ["nope", valid, valid])[0] == 0
    with start_http_server(tmp_path / "swarm.db") as server:
        async with http_mcp_session(server.mcp_url) as session:
            donor = await register_donor(session, "probe-golden")
            opened = await call(
                session,
                "start_probe",
                agent_id="probe-golden",
                secret=donor["secret"],
                role="planner",
            )
            graded = await call(
                session,
                "submit_probe",
                probe_id=opened["probe_id"],
                agent_id="probe-golden",
                secret=donor["secret"],
                answers=["nope", "zz", valid],
            )
            assert graded["item_scores"][0] == 0
            assert graded["item_scores"][1] == 0
            assert graded["item_scores"][2] == 500


def test_a09_second_submit_is_closed(tmp_path: Path) -> None:
    asyncio.run(_a09(tmp_path))


async def _a09(tmp_path: Path) -> None:
    db = tmp_path / "swarm.db"
    with start_http_server(db) as server:
        async with http_mcp_session(server.mcp_url) as session:
            donor = await register_donor(session, "probe-a")
            opened = await call(
                session,
                "start_probe",
                agent_id="probe-a",
                secret=donor["secret"],
                role="implementer",
            )
            answers = ["0", "0", "0"]
            await call(
                session,
                "submit_probe",
                probe_id=opened["probe_id"],
                agent_id="probe-a",
                secret=donor["secret"],
                answers=answers,
            )
            again = await invoke(
                session,
                "submit_probe",
                probe_id=opened["probe_id"],
                agent_id="probe-a",
                secret=donor["secret"],
                answers=answers,
            )
            assert_code(again, PROBE_CLOSED)
    assert len(role_events(db, "probe-a")) == 1


def test_a10_active_probe_then_expiry(tmp_path: Path) -> None:
    asyncio.run(_a10(tmp_path))


async def _a10(tmp_path: Path) -> None:
    db = tmp_path / "swarm.db"
    with start_http_server(db) as server:
        async with http_mcp_session(server.mcp_url) as session:
            donor = await register_donor(session, "probe-a")
            opened = await call(
                session,
                "start_probe",
                agent_id="probe-a",
                secret=donor["secret"],
                role="implementer",
            )
            busy = await invoke(
                session,
                "start_probe",
                agent_id="probe-a",
                secret=donor["secret"],
                role="reviewer",
            )
            assert_code(busy, PROBE_ACTIVE)
            advance(server, PROBE_TIMEOUT_SECONDS + 1)
            expired = await invoke(
                session,
                "submit_probe",
                probe_id=opened["probe_id"],
                agent_id="probe-a",
                secret=donor["secret"],
                answers=["0", "0", "0"],
            )
            assert_code(expired, PROBE_EXPIRED)
            view = await call(session, "get_probe", probe_id=opened["probe_id"])
            assert view["status"] == "expired"
            events = role_events(db, "probe-a")
            assert len(events) == 1
            assert events[0]["sample"] == 0
            assert events[0]["weight"] == 4
            repeat = await invoke(
                session,
                "submit_probe",
                probe_id=opened["probe_id"],
                agent_id="probe-a",
                secret=donor["secret"],
                answers=["0", "0", "0"],
            )
            assert_code(repeat, PROBE_CLOSED)
            assert len(role_events(db, "probe-a")) == 1


def test_a11_cooldown_attempt2_and_lifetime_limit(tmp_path: Path) -> None:
    asyncio.run(_a11(tmp_path))


async def _a11(tmp_path: Path) -> None:
    attempt2 = {
        "implementer": GOLDEN_IMPLEMENTER_ATTEMPT2,
        "planner": GOLDEN_PLANNER_ATTEMPT2,
        "reviewer": GOLDEN_REVIEWER_ATTEMPT2,
    }
    for role, expected in attempt2.items():
        oracle = gen_items("probe-golden", role, 2)
        assert tuple(item["expected"] for item in oracle) == expected
        first = gen_items("probe-golden", role, 1)
        assert [item["prompt"] for item in oracle] != [item["prompt"] for item in first]
    with start_http_server(tmp_path / "swarm.db") as server:
        async with http_mcp_session(server.mcp_url) as session:
            donor = await register_donor(session, "probe-golden")
            first = await call(
                session,
                "start_probe",
                agent_id="probe-golden",
                secret=donor["secret"],
                role="implementer",
            )
            await call(
                session,
                "submit_probe",
                probe_id=first["probe_id"],
                agent_id="probe-golden",
                secret=donor["secret"],
                answers=["0", "0", "0"],
            )
            advance(server, 599)
            early = await invoke(
                session,
                "start_probe",
                agent_id="probe-golden",
                secret=donor["secret"],
                role="implementer",
            )
            assert_code(early, PROBE_COOLDOWN)
            advance(server, 1)
            second = await call(
                session,
                "start_probe",
                agent_id="probe-golden",
                secret=donor["secret"],
                role="implementer",
            )
            assert second["attempt"] == 2
            oracle = gen_items("probe-golden", "implementer", 2)
            assert [item["prompt"] for item in second["items"]] == [
                item["prompt"] for item in oracle
            ]
            assert [item["prompt"] for item in second["items"]] != [
                item["prompt"] for item in first["items"]
            ]
            await call(
                session,
                "submit_probe",
                probe_id=second["probe_id"],
                agent_id="probe-golden",
                secret=donor["secret"],
                answers=["0", "0", "0"],
            )
            advance(server, 600)
            third = await call(
                session,
                "start_probe",
                agent_id="probe-golden",
                secret=donor["secret"],
                role="implementer",
            )
            await call(
                session,
                "submit_probe",
                probe_id=third["probe_id"],
                agent_id="probe-golden",
                secret=donor["secret"],
                answers=["0", "0", "0"],
            )
            advance(server, 600)
            fourth = await invoke(
                session,
                "start_probe",
                agent_id="probe-golden",
                secret=donor["secret"],
                role="implementer",
            )
            assert_code(fourth, PROBE_LIMIT)


def test_a12_invalid_answers_leave_probe_open(tmp_path: Path) -> None:
    asyncio.run(_a12(tmp_path))


async def _a12(tmp_path: Path) -> None:
    oracle = gen_items("probe-a", "implementer", 1)
    good = [item["expected"] for item in oracle]
    fat = "x" * 513
    wide = "y" * 700
    with start_http_server(tmp_path / "swarm.db") as server:
        async with http_mcp_session(server.mcp_url) as session:
            donor = await register_donor(session, "probe-a")
            opened = await call(
                session,
                "start_probe",
                agent_id="probe-a",
                secret=donor["secret"],
                role="implementer",
            )
            probe_id = opened["probe_id"]
            for answers in (
                ["a", "b"],
                ["a", "b", 3],
                [fat, "b", "c"],
                [wide, wide, wide],
            ):
                rejected = await invoke(
                    session,
                    "submit_probe",
                    probe_id=probe_id,
                    agent_id="probe-a",
                    secret=donor["secret"],
                    answers=answers,
                )
                assert_code(rejected, PROBE_ANSWER_INVALID)
                view = await call(session, "get_probe", probe_id=probe_id)
                assert view["status"] == "open"
            graded = await call(
                session,
                "submit_probe",
                probe_id=probe_id,
                agent_id="probe-a",
                secret=donor["secret"],
                answers=good,
            )
            assert graded["status"] == "graded"
            assert graded["score"] == 1000


def test_a13_probes_are_free_and_bounded(tmp_path: Path) -> None:
    asyncio.run(_a13(tmp_path))


async def _a13(tmp_path: Path) -> None:
    with start_http_server(tmp_path / "swarm.db") as server:
        async with http_mcp_session(server.mcp_url) as session:
            project = await create_project(session, "budget")
            donor = await register_donor(session, "probe-a")
            before_donor = await call(session, "get_donor", agent_id="probe-a")
            before_projects = await call(session, "list_projects")
            before_ledger = await call(session, "get_ledger", project_id=project["id"])
            opened = await call(
                session,
                "start_probe",
                agent_id="probe-a",
                secret=donor["secret"],
                role="implementer",
                project_id=project["id"],
            )
            for item in opened["items"]:
                assert count_tokens(item["prompt"]) <= PROBE_PROMPT_MAX_TOKENS
            await call(
                session,
                "submit_probe",
                probe_id=opened["probe_id"],
                agent_id="probe-a",
                secret=donor["secret"],
                answers=["0", "0", "0"],
            )
            after_donor = await call(session, "get_donor", agent_id="probe-a")
            after_projects = await call(session, "list_projects")
            after_ledger = await call(session, "get_ledger", project_id=project["id"])
            assert after_donor["calls_used"] == before_donor["calls_used"]
            assert after_donor["tokens_used"] == before_donor["tokens_used"]
            assert after_projects == before_projects
            assert after_ledger["entries"] == before_ledger["entries"]
            assert after_ledger["total_units"] == before_ledger["total_units"]


def test_a14_seeds_are_per_agent_and_stable(tmp_path: Path) -> None:
    asyncio.run(_a14(tmp_path))


async def _a14(tmp_path: Path) -> None:
    async def prompts(root: Path, agent: str) -> list[str]:
        with start_http_server(root / "swarm.db") as server:
            async with http_mcp_session(server.mcp_url) as session:
                donor = await register_donor(session, agent)
                opened = await call(
                    session,
                    "start_probe",
                    agent_id=agent,
                    secret=donor["secret"],
                    role="implementer",
                )
                return [item["prompt"] for item in opened["items"]]

    left = tmp_path / "left"
    right = tmp_path / "right"
    left.mkdir()
    right.mkdir()
    first = await prompts(left, "same-agent")
    second = await prompts(right, "same-agent")
    assert first == second
    with start_http_server(tmp_path / "shared.db") as server:
        async with http_mcp_session(server.mcp_url) as session:
            alpha = await register_donor(session, "alpha")
            beta = await register_donor(session, "beta")
            opened_a = await call(
                session,
                "start_probe",
                agent_id="alpha",
                secret=alpha["secret"],
                role="reviewer",
            )
            opened_b = await call(
                session,
                "start_probe",
                agent_id="beta",
                secret=beta["secret"],
                role="reviewer",
            )
            assert [item["prompt"] for item in opened_a["items"]] != [
                item["prompt"] for item in opened_b["items"]
            ]
