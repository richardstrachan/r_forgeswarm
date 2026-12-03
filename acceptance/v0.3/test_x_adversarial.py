"""v0.3 acceptance X: races, confused deputies, and the manifest.

Parallel votes and parallel puts must not slip past the unique vote or the
byte cap. Steward and donor bearers are not interchangeable. The manifest
covers every other file in this directory.
"""

from __future__ import annotations

import asyncio
import hashlib
import sqlite3
from contextlib import AsyncExitStack
from pathlib import Path

import pytest
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client

from contract import (
    ALREADY_VOTED,
    IMMUTABLE_TABLES,
    QUOTA_EXCEEDED,
    ROLE_CONFUSION,
    V02_STEER_ROUTES,
    V02_TOOLS,
    trigger_names,
)
from support import (
    assert_code,
    b64_encode,
    call,
    http_mcp_session,
    http_request,
    start_http_server,
    steer_post,
    tool_text,
)


def test_eight_parallel_votes_one_winner(tmp_path: Path):
    asyncio.run(_votes(tmp_path))


async def _votes(tmp_path: Path) -> None:
    db_path = tmp_path / "swarm.db"
    with start_http_server(db_path) as server:
        async with http_mcp_session(server.mcp_url) as session:
            project = await call(session, "create_project", goal="race", constraints="one vote")
            donors = []
            for name in ("donor-a", "donor-b", "donor-c"):
                donors.append(await call(session, "register_donor", agent_id=name))
            proposal = await call(
                session,
                "create_proposal",
                project_id=project["id"],
                agent_id="donor-a",
                kind="note",
                payload={"text": "race"},
            )
            assert proposal["electorate_weight"] == 3
        secret = donors[0]["secret"]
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
                        "cast_vote",
                        {
                            "proposal_id": proposal["id"],
                            "agent_id": "donor-a",
                            "secret": secret,
                            "choice": "yes",
                        },
                    )
                    for raced in sessions
                ]
            )
        winners = [result for result in results if not result.isError]
        losers = [result for result in results if result.isError]
        assert len(winners) == 1, [tool_text(result)[:160] for result in results]
        assert len(losers) == 7
        for loser in losers:
            assert_code(loser, ALREADY_VOTED)


def test_concurrent_puts_never_exceed_byte_cap(tmp_path: Path):
    asyncio.run(_puts(tmp_path))


async def _puts(tmp_path: Path) -> None:
    db_path = tmp_path / "swarm.db"
    with start_http_server(db_path) as server:
        async with http_mcp_session(server.mcp_url) as session:
            project = await call(session, "create_project", goal="cap", constraints="")
            await call(session, "register_donor", agent_id="donor-a", byte_cap=100)
            project_id = project["id"]
        payloads = [f"{index:02d}".encode() + b"y" * 38 for index in range(8)]
        assert {len(payload) for payload in payloads} == {40}
        async with AsyncExitStack() as stack:
            sessions = []
            for _ in payloads:
                read, write, _sid = await stack.enter_async_context(
                    streamable_http_client(server.mcp_url)
                )
                raced = await stack.enter_async_context(ClientSession(read, write))
                await raced.initialize()
                sessions.append(raced)
            results = await asyncio.gather(
                *[
                    raced.call_tool(
                        "artifact_put",
                        {
                            "project_id": project_id,
                            "name": f"part-{index}.bin",
                            "content_b64": b64_encode(payload),
                            "agent_id": "donor-a",
                        },
                    )
                    for index, (raced, payload) in enumerate(zip(sessions, payloads))
                ]
            )
        wins = [result for result in results if not result.isError]
        losses = [result for result in results if result.isError]
        assert len(wins) == 2, [tool_text(result)[:160] for result in results]
        assert len(losses) == 6
        for loss in losses:
            assert_code(loss, QUOTA_EXCEEDED)
        async with http_mcp_session(server.mcp_url) as session:
            donor = await call(session, "get_donor", agent_id="donor-a")
        assert donor["bytes_used"] == 80


def test_role_confusion_and_bearer_case(tmp_path: Path):
    asyncio.run(_roles(tmp_path))


async def _roles(tmp_path: Path) -> None:
    db_path = tmp_path / "swarm.db"
    with start_http_server(db_path) as server:
        async with http_mcp_session(server.mcp_url) as session:
            project = await call(session, "create_project", goal="roles", constraints="")
            donor = await call(session, "register_donor", agent_id="donor-a")
            proposal = await call(
                session,
                "create_proposal",
                project_id=project["id"],
                agent_id="donor-a",
                kind="note",
                payload={"text": "auth"},
            )
        steward_as_voter = http_request(
            server.base_url,
            "POST",
            "/steer/vote",
            token=server.token,
            json_body={"proposal_id": proposal["id"], "choice": "yes"},
        )
        assert steward_as_voter.status_code == 403
        assert steward_as_voter.json()["code"] == ROLE_CONFUSION
        listed = await _listed(server.mcp_url, project["id"])
        assert listed[0]["yes_weight"] == 0
        donor_as_steward = http_request(
            server.base_url,
            "POST",
            "/steer/donor-tier",
            authorization=f"Bearer {donor['secret']}",
            json_body={"agent_id": "donor-a", "tier": "tier2"},
        )
        assert donor_as_steward.status_code == 401
        donor_veto = http_request(
            server.base_url,
            "POST",
            f"/steer/proposals/{proposal['id']}/veto",
            authorization=f"Bearer {donor['secret']}",
            json_body={},
        )
        assert donor_veto.status_code == 401


async def _listed(mcp_url: str, project_id: int) -> list:
    async with http_mcp_session(mcp_url) as session:
        return await call(session, "list_proposals", project_id=project_id)


def test_secret_is_absent_from_reads_and_logs(tmp_path: Path):
    asyncio.run(_leak(tmp_path))


async def _leak(tmp_path: Path) -> None:
    db_path = tmp_path / "swarm.db"
    with start_http_server(db_path) as server:
        async with http_mcp_session(server.mcp_url) as session:
            await call(session, "create_project", goal="quiet", constraints="")
            donor = await call(session, "register_donor", agent_id="donor-a")
            secret = donor["secret"]
            fetched = await call(session, "get_donor", agent_id="donor-a")
            projects = await call(session, "list_projects")
        state = http_request(server.base_url, "GET", "/api/state")
        audit = http_request(server.base_url, "GET", "/steer/audit", token=server.token)
        surfaces = [
            state.text,
            audit.text,
            str(fetched),
            str(projects),
            server.log_text(),
        ]
        for surface in surfaces:
            assert secret not in surface


def test_immutable_tables_reject_update_and_delete(tmp_path: Path):
    asyncio.run(_seed_immutable(tmp_path))
    conn = sqlite3.connect(tmp_path / "swarm.db")
    conn.isolation_level = None
    columns = {
        "blobs": "size",
        "artifacts": "size",
        "ref_history": "actor",
        "ledger": "units",
        "votes": "weight",
        "audit_log": "actor",
    }
    try:
        for table in IMMUTABLE_TABLES:
            present = conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?",
                (table,),
            ).fetchone()
            assert present, table
            count = conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
            assert count >= 1, table
            update_name, delete_name = trigger_names(table)
            names = {
                row[0]
                for row in conn.execute(
                    "SELECT name FROM sqlite_master WHERE type='trigger' AND tbl_name=?",
                    (table,),
                )
            }
            assert update_name in names, names
            assert delete_name in names, names
            column = columns[table]
            with pytest.raises(sqlite3.IntegrityError, match="immutable"):
                conn.execute(f"UPDATE {table} SET {column}={column}")
            with pytest.raises(sqlite3.IntegrityError, match="immutable"):
                conn.execute(f"DELETE FROM {table}")
    finally:
        conn.close()


async def _seed_immutable(tmp_path: Path) -> None:
    db_path = tmp_path / "swarm.db"
    with start_http_server(db_path) as server:
        async with http_mcp_session(server.mcp_url) as session:
            project = await call(session, "create_project", goal="immutable", constraints="")
            donor = await call(session, "register_donor", agent_id="donor-a", capabilities=["build"])
            plan = await call(
                session,
                "submit_plan",
                project_id=project["id"],
                tasks=[{"title": "slice", "min_tier": "tier0", "required_caps": ["build"]}],
            )
            await call(
                session,
                "claim_task",
                task_id=plan["created_tasks"][0]["id"],
                agent_id="donor-a",
            )
            stored = await call(
                session,
                "artifact_put",
                project_id=project["id"],
                name="a.txt",
                content_b64=b64_encode(b"a"),
                agent_id="donor-a",
            )
            await call(
                session,
                "artifact_promote",
                project_id=project["id"],
                ref="slice/a",
                artifact_id=stored["id"],
                agent_id="donor-a",
            )
            proposal = await call(
                session,
                "create_proposal",
                project_id=project["id"],
                agent_id="donor-a",
                kind="note",
                payload={"text": "keep"},
            )
            await call(
                session,
                "cast_vote",
                proposal_id=proposal["id"],
                agent_id="donor-a",
                secret=donor["secret"],
                choice="no",
            )


def test_manifest_sha256_matches_tree():
    root = Path(__file__).resolve().parents[2]
    manifest = root / "acceptance" / "v0.3" / "MANIFEST.sha256"
    lines = [line for line in manifest.read_text(encoding="utf-8").splitlines() if line]
    recorded = []
    for line in lines:
        digest, rel = line.split("  ", 1)
        recorded.append(rel)
        assert hashlib.sha256((root / rel).read_bytes()).hexdigest() == digest
    folder = root / "acceptance" / "v0.3"
    on_disk = sorted(
        f"acceptance/v0.3/{path.name}"
        for path in folder.iterdir()
        if path.is_file() and path.name != "MANIFEST.sha256"
    )
    assert recorded == sorted(recorded)
    assert recorded == on_disk


def test_v02_tools_and_steer_routes_remain(tmp_path: Path):
    asyncio.run(_compat(tmp_path))


async def _compat(tmp_path: Path) -> None:
    db_path = tmp_path / "swarm.db"
    with start_http_server(db_path) as server:
        for path in V02_STEER_ROUTES:
            missing = steer_post(server.base_url, path, {}, None)
            assert missing.status_code == 401, path
        async with http_mcp_session(server.mcp_url) as session:
            listed = await session.list_tools()
            names = {tool.name for tool in listed.tools}
            missing = [name for name in V02_TOOLS if name not in names]
            assert missing == []
            project = await call(session, "create_project", goal="compat", constraints="v02")
            plan = await call(
                session,
                "submit_plan",
                project_id=project["id"],
                tasks=[{"title": "still here"}],
            )
            task_id = plan["created_tasks"][0]["id"]
            claimed = await call(session, "claim_task", task_id=task_id, agent_id="impl-1")
            assert claimed["status"] == "claimed"
            assert claimed["claimed_by"] == "impl-1"


def test_lowercase_and_empty_bearer_are_401(tmp_path: Path):
    db_path = tmp_path / "swarm.db"
    token = "SteerToken"
    with start_http_server(db_path, token=token) as server:
        for authorization in (
            f"bearer {token}",
            f"BEARER {token}",
            "Bearer",
            "",
        ):
            response = http_request(
                server.base_url,
                "POST",
                "/steer/pause",
                authorization=authorization,
                json_body={"project_id": 1},
            )
            assert response.status_code == 401, authorization
