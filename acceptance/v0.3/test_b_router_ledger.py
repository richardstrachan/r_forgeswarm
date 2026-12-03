"""v0.3 acceptance B: donor router, quotas, and the hash-chained ledger.

``register_donor`` shows the secret once. Claim checks run in a fixed order
inside one immediate transaction. The ledger is canonical JSON, append-only,
and ``verify_ledger`` recomputes it.
"""

from __future__ import annotations

import asyncio
import hashlib
import re
import sqlite3
from pathlib import Path

from contract import (
    AGENT_UNKNOWN,
    CAPABILITY_MISSING,
    CLAIM_CHECK_ORDER,
    DEFAULT_TIER,
    DONOR_SECRET_COLUMN,
    DUPLICATE,
    GENESIS_HASH,
    LEDGER_HASH_FIELDS,
    LEDGER_UNITS,
    PAUSED,
    QUOTA_EXCEEDED,
    RATE_LIMITED,
    TIER_INSUFFICIENT,
    TIER_WEIGHTS,
    chain_hash,
    count_tokens,
    tier_weight,
    trigger_names,
)
from support import (
    assert_code,
    assert_steer_ok,
    b64_encode,
    call,
    db_bytes,
    http_mcp_session,
    start_http_server,
    steer_post,
    tool_text,
)

_SECRET = re.compile(r"^[0-9a-f]{64}$")


def test_register_donor_returns_one_time_hex_secret(tmp_path: Path):
    asyncio.run(_secret_once(tmp_path))


async def _secret_once(tmp_path: Path) -> None:
    db_path = tmp_path / "swarm.db"
    with start_http_server(db_path) as server:
        async with http_mcp_session(server.mcp_url) as session:
            first = await call(
                session,
                "register_donor",
                agent_id="donor-a",
                capabilities=["build", "review"],
            )
            assert first["tier"] == DEFAULT_TIER
            assert first["agent_id"] == "donor-a"
            assert _SECRET.fullmatch(first["secret"])
            assert first["capabilities"] == ["build", "review"]
            again = await session.call_tool(
                "register_donor",
                {"agent_id": "donor-a", "capabilities": ["build"]},
            )
            assert_code(again, DUPLICATE)
            assert first["secret"] not in tool_text(again)
            other = await call(session, "register_donor", agent_id="donor-b")
            assert other["secret"] != first["secret"]
            assert other["capabilities"] == []


def test_get_donor_and_database_omit_raw_secret(tmp_path: Path):
    asyncio.run(_hidden(tmp_path))


async def _hidden(tmp_path: Path) -> None:
    db_path = tmp_path / "swarm.db"
    with start_http_server(db_path) as server:
        async with http_mcp_session(server.mcp_url) as session:
            created = await call(session, "register_donor", agent_id="donor-a", capabilities=["build"])
            secret = created["secret"]
            donor = await call(session, "get_donor", agent_id="donor-a")
            encoded = str(donor)
            assert secret not in encoded
            assert "secret" not in donor
            assert DONOR_SECRET_COLUMN not in donor
            assert donor["tier"] == "tier0"
            assert donor["weight"] == TIER_WEIGHTS["tier0"]
            assert donor["bytes_used"] == 0
            assert donor["calls_used"] == 0
            assert donor["tokens_used"] == 0
    digest = hashlib.sha256(secret.encode("ascii")).hexdigest()
    conn = sqlite3.connect(db_path)
    try:
        row = conn.execute(
            f"SELECT {DONOR_SECRET_COLUMN} FROM donors WHERE agent_id=?",
            ("donor-a",),
        ).fetchone()
    finally:
        conn.close()
    assert row[0] == digest
    assert secret.encode("ascii") not in db_bytes(db_path)


def test_tier_weights_and_steward_assigns_tier2(tmp_path: Path):
    asyncio.run(_tiers(tmp_path))


async def _tiers(tmp_path: Path) -> None:
    db_path = tmp_path / "swarm.db"
    with start_http_server(db_path) as server:
        async with http_mcp_session(server.mcp_url) as session:
            await call(session, "register_donor", agent_id="donor-a")
            for tier, weight in TIER_WEIGHTS.items():
                body = assert_steer_ok(
                    steer_post(
                        server.base_url,
                        "/steer/donor-tier",
                        {"agent_id": "donor-a", "tier": tier},
                        server.token,
                    )
                )
                assert body["weight"] == weight
                donor = await call(session, "get_donor", agent_id="donor-a")
                assert donor["tier"] == tier
                assert donor["weight"] == tier_weight(tier)
            unknown = steer_post(
                server.base_url,
                "/steer/donor-tier",
                {"agent_id": "missing", "tier": "tier1"},
                server.token,
            )
            assert unknown.status_code == 400
            assert unknown.json()["code"] == AGENT_UNKNOWN


def test_claim_checks_run_in_fixed_order(tmp_path: Path):
    assert CLAIM_CHECK_ORDER == (
        PAUSED,
        AGENT_UNKNOWN,
        TIER_INSUFFICIENT,
        CAPABILITY_MISSING,
        QUOTA_EXCEEDED,
        RATE_LIMITED,
    )
    asyncio.run(_order(tmp_path))


async def _order(tmp_path: Path) -> None:
    db_path = tmp_path / "swarm.db"
    with start_http_server(db_path) as server:
        async with http_mcp_session(server.mcp_url) as session:
            project = await call(session, "create_project", goal="order", constraints="gates")
            project_id = project["id"]

            async def task(title: str, min_tier: str, caps: list[str]) -> int:
                plan = await call(
                    session,
                    "submit_plan",
                    project_id=project_id,
                    tasks=[{"title": title, "min_tier": min_tier, "required_caps": caps}],
                )
                return plan["created_tasks"][0]["id"]

            paused_id = await task("paused", "tier2", ["gpu"])
            assert_steer_ok(
                steer_post(
                    server.base_url, "/steer/pause", {"project_id": project_id}, server.token
                )
            )
            paused = await session.call_tool(
                "claim_task", {"task_id": paused_id, "agent_id": "ghost"}
            )
            assert_code(paused, PAUSED)
            assert_steer_ok(
                steer_post(
                    server.base_url, "/steer/resume", {"project_id": project_id}, server.token
                )
            )
            unknown = await session.call_tool(
                "claim_task", {"task_id": paused_id, "agent_id": "ghost"}
            )
            assert_code(unknown, AGENT_UNKNOWN)

            await call(
                session,
                "register_donor",
                agent_id="low",
                capabilities=["build"],
                call_cap=0,
                rate_per_min=0,
            )
            low_id = await task("low", "tier2", ["gpu"])
            low = await session.call_tool("claim_task", {"task_id": low_id, "agent_id": "low"})
            assert_code(low, TIER_INSUFFICIENT)

            assert_steer_ok(
                steer_post(
                    server.base_url,
                    "/steer/donor-tier",
                    {"agent_id": "low", "tier": "tier2"},
                    server.token,
                )
            )
            missing = await session.call_tool(
                "claim_task", {"task_id": low_id, "agent_id": "low"}
            )
            assert_code(missing, CAPABILITY_MISSING)

            await call(
                session,
                "register_donor",
                agent_id="capped",
                capabilities=["gpu"],
                call_cap=0,
                rate_per_min=0,
            )
            assert_steer_ok(
                steer_post(
                    server.base_url,
                    "/steer/donor-tier",
                    {"agent_id": "capped", "tier": "tier2"},
                    server.token,
                )
            )
            quota_id = await task("quota", "tier2", ["gpu"])
            quota = await session.call_tool(
                "claim_task", {"task_id": quota_id, "agent_id": "capped"}
            )
            assert_code(quota, QUOTA_EXCEEDED)

            await call(
                session,
                "register_donor",
                agent_id="rated",
                capabilities=["gpu"],
                rate_per_min=0,
            )
            assert_steer_ok(
                steer_post(
                    server.base_url,
                    "/steer/donor-tier",
                    {"agent_id": "rated", "tier": "tier2"},
                    server.token,
                )
            )
            rate_id = await task("rate", "tier2", ["gpu"])
            rated = await session.call_tool(
                "claim_task", {"task_id": rate_id, "agent_id": "rated"}
            )
            assert_code(rated, RATE_LIMITED)

            await call(
                session, "register_donor", agent_id="ready", capabilities=["gpu"]
            )
            ready_id = await task("ready", "tier0", ["gpu"])
            won = await call(session, "claim_task", task_id=ready_id, agent_id="ready")
            assert won["claimed_by"] == "ready"
            assert won["status"] == "claimed"


def test_call_cap_blocks_before_a_successful_claim(tmp_path: Path):
    asyncio.run(_calls(tmp_path))


async def _calls(tmp_path: Path) -> None:
    db_path = tmp_path / "swarm.db"
    with start_http_server(db_path) as server:
        async with http_mcp_session(server.mcp_url) as session:
            project = await call(session, "create_project", goal="calls", constraints="")
            await call(session, "register_donor", agent_id="donor-a", call_cap=1)
            plan = await call(
                session,
                "submit_plan",
                project_id=project["id"],
                tasks=[
                    {"title": "one", "min_tier": "tier0", "required_caps": []},
                    {"title": "two", "min_tier": "tier0", "required_caps": []},
                ],
            )
            first_id, second_id = (row["id"] for row in plan["created_tasks"])
            won = await call(session, "claim_task", task_id=first_id, agent_id="donor-a")
            assert won["claimed_by"] == "donor-a"
            blocked = await session.call_tool(
                "claim_task", {"task_id": second_id, "agent_id": "donor-a"}
            )
            assert_code(blocked, QUOTA_EXCEEDED)
            donor = await call(session, "get_donor", agent_id="donor-a")
            assert donor["calls_used"] == 1


def test_rate_window_is_sixty_seconds_on_the_test_clock(tmp_path: Path):
    asyncio.run(_rate(tmp_path))


async def _rate(tmp_path: Path) -> None:
    db_path = tmp_path / "swarm.db"
    with start_http_server(db_path) as server:
        async with http_mcp_session(server.mcp_url) as session:
            project = await call(session, "create_project", goal="rate", constraints="")
            await call(session, "register_donor", agent_id="donor-a", rate_per_min=1)
            plan = await call(
                session,
                "submit_plan",
                project_id=project["id"],
                tasks=[
                    {"title": f"slice-{index}", "min_tier": "tier0", "required_caps": []}
                    for index in range(3)
                ],
            )
            ids = [row["id"] for row in plan["created_tasks"]]
            await call(session, "claim_task", task_id=ids[0], agent_id="donor-a")
            limited = await session.call_tool(
                "claim_task", {"task_id": ids[1], "agent_id": "donor-a"}
            )
            assert_code(limited, RATE_LIMITED)
            moved = assert_steer_ok(
                steer_post(
                    server.base_url,
                    "/steer/_test/advance",
                    {"seconds": 59},
                    server.token,
                )
            )
            assert "now" in moved
            still = await session.call_tool(
                "claim_task", {"task_id": ids[1], "agent_id": "donor-a"}
            )
            assert_code(still, RATE_LIMITED)
            assert_steer_ok(
                steer_post(
                    server.base_url,
                    "/steer/_test/advance",
                    {"seconds": 1},
                    server.token,
                )
            )
            freed = await call(session, "claim_task", task_id=ids[1], agent_id="donor-a")
            assert freed["claimed_by"] == "donor-a"


def test_byte_cap_and_token_cap(tmp_path: Path):
    asyncio.run(_budgets(tmp_path))


async def _budgets(tmp_path: Path) -> None:
    db_path = tmp_path / "swarm.db"
    text = "hello"
    assert count_tokens(text) == 1
    with start_http_server(db_path) as server:
        async with http_mcp_session(server.mcp_url) as session:
            project = await call(session, "create_project", goal="budget", constraints="")
            project_id = project["id"]
            await call(session, "register_donor", agent_id="bytes", byte_cap=5)
            await call(session, "register_donor", agent_id="tokens", token_cap=1)
            fitted = await call(
                session,
                "artifact_put",
                project_id=project_id,
                name="fit.txt",
                content_b64=b64_encode(b"hello"),
                agent_id="bytes",
            )
            assert fitted["bytes_charged"] == 5
            overflow = await session.call_tool(
                "artifact_put",
                {
                    "project_id": project_id,
                    "name": "over.txt",
                    "content_b64": b64_encode(b"!"),
                    "agent_id": "bytes",
                },
            )
            assert_code(overflow, QUOTA_EXCEEDED)
            donor = await call(session, "get_donor", agent_id="bytes")
            assert donor["bytes_used"] == 5
            spent = await call(
                session,
                "artifact_put",
                project_id=project_id,
                name="word.txt",
                content_b64=b64_encode(text.encode()),
                agent_id="tokens",
            )
            assert count_tokens(text) == 1
            assert spent["id"]
            too_many = await session.call_tool(
                "artifact_put",
                {
                    "project_id": project_id,
                    "name": "next.txt",
                    "content_b64": b64_encode(b"world"),
                    "agent_id": "tokens",
                },
            )
            assert_code(too_many, QUOTA_EXCEEDED)
            token_donor = await call(session, "get_donor", agent_id="tokens")
            assert token_donor["tokens_used"] == 1


def test_ledger_is_hash_chained_canonical_json(tmp_path: Path):
    asyncio.run(_ledger(tmp_path))


async def _ledger(tmp_path: Path) -> None:
    db_path = tmp_path / "swarm.db"
    with start_http_server(db_path) as server:
        async with http_mcp_session(server.mcp_url) as session:
            project = await call(session, "create_project", goal="ledger", constraints="")
            project_id = project["id"]
            registered = await call(session, "register_donor", agent_id="donor-a")
            secret = registered["secret"]
            await call(session, "register_agent", agent_id="rev-b", role="reviewer")
            plan = await call(
                session,
                "submit_plan",
                project_id=project_id,
                tasks=[{"title": "slice"}],
            )
            task_id = plan["created_tasks"][0]["id"]
            await call(session, "claim_task", task_id=task_id, agent_id="donor-a")
            await call(
                session,
                "artifact_put",
                project_id=project_id,
                name="out.txt",
                content_b64=b64_encode(b"out\n"),
                agent_id="donor-a",
            )
            await call(
                session,
                "run_checks",
                task_id=task_id,
                command="python -c \"print('ok')\"",
                cwd=str(tmp_path),
                agent_id="donor-a",
                timeout_seconds=30,
            )
            submission = await call(
                session,
                "submit_for_review",
                task_id=task_id,
                agent_id="donor-a",
                content="shipped",
            )
            review = await call(
                session,
                "post_review",
                submission_id=submission["id"],
                agent_id="rev-b",
                verdict="approve",
                comments="ok",
            )
            assert review["verdict"] == "approve"
            proposal = await call(
                session,
                "create_proposal",
                project_id=project_id,
                agent_id="donor-a",
                kind="note",
                payload={"text": "ship it"},
            )
            assert proposal["electorate_weight"] == 1
            voted = await call(
                session,
                "cast_vote",
                proposal_id=proposal["id"],
                agent_id="donor-a",
                secret=secret,
                choice="yes",
            )
            assert voted["status"] == "passed"
            ledger = await call(session, "get_ledger", project_id=project_id)
            verified = await call(session, "verify_ledger", project_id=project_id)
            _assert_chain(ledger["entries"])
            assert ledger["head"] == ledger["entries"][-1]["entry_hash"]
            assert verified["ok"] is True
            assert verified["head"] == ledger["head"]
            assert verified["entries"] == len(ledger["entries"])
            expected = [
                ("task", LEDGER_UNITS["task"], "donor-a"),
                ("artifact", LEDGER_UNITS["artifact"], "donor-a"),
                ("review", LEDGER_UNITS["review"], "rev-b"),
                ("vote", LEDGER_UNITS["vote"], "donor-a"),
                ("passed_proposal", LEDGER_UNITS["passed_proposal"], "donor-a"),
            ]
            assert [
                (row["kind"], row["units"], row["actor"]) for row in ledger["entries"]
            ] == expected
            assert ledger["total_units"] == sum(units for _, units, _ in expected)


def _assert_chain(entries: list[dict]) -> None:
    prev = GENESIS_HASH
    for index, entry in enumerate(entries, start=1):
        assert entry["seq"] == index
        assert entry["prev_hash"] == prev
        body = {key: entry[key] for key in LEDGER_HASH_FIELDS}
        assert entry["entry_hash"] == chain_hash(prev, body)
        prev = entry["entry_hash"]


def test_verify_ledger_detects_a_tampered_row(tmp_path: Path):
    asyncio.run(_tamper_setup(tmp_path))
    db_path = tmp_path / "swarm.db"
    conn = sqlite3.connect(db_path)
    conn.isolation_level = None
    try:
        conn.execute(f"DROP TRIGGER {trigger_names('ledger')[0]}")
        conn.execute("UPDATE ledger SET units = units + 9 WHERE seq = 1")
    finally:
        conn.close()

    conn = sqlite3.connect(db_path)
    try:
        project_id = conn.execute("SELECT id FROM projects").fetchone()[0]
    finally:
        conn.close()

    async def _check() -> None:
        with start_http_server(db_path) as server:
            async with http_mcp_session(server.mcp_url) as session:
                verified = await call(session, "verify_ledger", project_id=project_id)
                assert verified["ok"] is False
                assert verified["bad_seq"] == 1

    asyncio.run(_check())


async def _tamper_setup(tmp_path: Path) -> None:
    db_path = tmp_path / "swarm.db"
    with start_http_server(db_path) as server:
        async with http_mcp_session(server.mcp_url) as session:
            project = await call(session, "create_project", goal="tamper", constraints="")
            await call(session, "register_donor", agent_id="donor-a")
            plan = await call(
                session,
                "submit_plan",
                project_id=project["id"],
                tasks=[{"title": "slice"}],
            )
            await call(
                session,
                "claim_task",
                task_id=plan["created_tasks"][0]["id"],
                agent_id="donor-a",
            )
            await call(
                session,
                "artifact_put",
                project_id=project["id"],
                name="x.txt",
                content_b64=b64_encode(b"x"),
                agent_id="donor-a",
            )
