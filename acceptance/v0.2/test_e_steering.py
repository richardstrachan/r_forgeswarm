"""v0.2 acceptance E: token-gated steering API and the HTML console.

The frozen contract is `steering_api.json`. Missing or invalid
`FORGESWARM_STEER_TOKEN` bearer tokens return 401 before body validation.
`GET /` is unauthenticated HTML and exposes the `data-testid` controls.
"""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

import httpx

from contract import (
    EARLY_STOP,
    EARLY_STOP_K,
    EARLY_STOPPED_STATUS,
    MAX_BRIEF_LINES,
    MAX_BRIEF_TOKENS,
    PREFIX_LINES,
    brief_prefix,
)
from support import (
    assert_code,
    assert_steer_ok,
    call,
    contents_of,
    http_mcp_session,
    list_decision_rows,
    load_steering_spec,
    read_frontier_brief,
    start_http_server,
    steer_post,
    task_by_id,
)
from token_budget import count_tokens

SPEC = load_steering_spec()


def _path(name: str) -> str:
    for endpoint in SPEC["endpoints"]:
        if endpoint["path"] == name:
            return endpoint["path"]
    raise AssertionError(name)


def test_steering_rejects_missing_and_invalid_tokens(tmp_path: Path):
    assert SPEC["auth"]["env"] == "FORGESWARM_STEER_TOKEN"
    assert SPEC["auth"]["header"] == "Authorization"
    assert SPEC["auth"]["scheme"] == "Bearer"
    assert SPEC["auth"]["missing_or_invalid_status"] == 401
    db_path = tmp_path / "steer.db"
    with start_http_server(db_path, token="correct-token") as server:
        for endpoint in SPEC["endpoints"]:
            assert endpoint["auth"] is True
            missing = steer_post(server.base_url, endpoint["path"], {}, token=None)
            invalid = steer_post(server.base_url, endpoint["path"], {}, token="not-the-token")
            assert missing.status_code == 401, endpoint["path"]
            assert invalid.status_code == 401, endpoint["path"]


def test_dashboard_html_exposes_required_testids(tmp_path: Path):
    dashboard = SPEC["dashboard"]
    db_path = tmp_path / "steer.db"
    with start_http_server(db_path) as server:
        response = httpx.get(server.base_url + dashboard["path"], timeout=10)
        assert response.status_code == dashboard["success_status"]
        content_type = response.headers.get("content-type", "")
        assert content_type.startswith(dashboard["content_type_prefix"])
        for testid in dashboard["required_testids"]:
            double = f'data-testid="{testid}"'
            single = f"data-testid='{testid}'"
            assert double in response.text or single in response.text, testid


def test_noise_is_hidden_and_high_signal_wins_budget_pressure(tmp_path: Path):
    asyncio.run(_tags(tmp_path))


async def _tags(tmp_path: Path) -> None:
    filler = "hugefiller " + " ".join(["pad"] * 2999)
    assert count_tokens(filler) > MAX_BRIEF_TOKENS
    db_path = tmp_path / "steer.db"
    with start_http_server(db_path) as server:
        async with http_mcp_session(server.mcp_url) as session:
            project = await call(
                session, "create_project", goal="signals", constraints="budget the brief"
            )
            project_id = project["id"]
            plan = await call(
                session,
                "submit_plan",
                project_id=project_id,
                tasks=[{"title": "slice"}],
            )
            task_id = plan["created_tasks"][0]["id"]
            await call(session, "claim_task", task_id=task_id, agent_id="impl-1")
            noise = await call(
                session,
                "save_context",
                project_id=project_id,
                key="noise",
                content="noisepost",
                tags=[],
                agent_id="impl-1",
                task_id=task_id,
            )
            signal = await call(
                session,
                "save_context",
                project_id=project_id,
                key="signal",
                content="signalpost",
                tags=[],
                agent_id="impl-1",
                task_id=task_id,
            )
            await call(
                session,
                "save_context",
                project_id=project_id,
                key="keep",
                content="keepuntagged",
                tags=[],
                agent_id="impl-1",
                task_id=task_id,
            )
            await call(
                session,
                "save_context",
                project_id=project_id,
                key="filler",
                content=filler,
                tags=[],
                agent_id="impl-1",
                task_id=task_id,
            )
            await call(
                session,
                "run_checks",
                task_id=task_id,
                command="python -c \"print('ok')\"",
                cwd=str(tmp_path),
            )
            before = await read_frontier_brief(session, project_id)
            assert "noisepost" in before

            tagged_noise = steer_post(
                server.base_url,
                _path("/steer/tag"),
                {"project_id": project_id, "entry_id": noise["id"], "tag": "noise"},
                server.token,
            )
            assert_steer_ok(tagged_noise)
            tagged_signal = steer_post(
                server.base_url,
                _path("/steer/tag"),
                {"project_id": project_id, "entry_id": signal["id"], "tag": "high-signal"},
                server.token,
            )
            assert_steer_ok(tagged_signal)

            brief = await read_frontier_brief(session, project_id)
            assert len(brief.splitlines()) <= MAX_BRIEF_LINES
            assert count_tokens(brief) <= MAX_BRIEF_TOKENS
            assert "noisepost" not in brief
            assert "hugefiller" not in brief
            assert "signalpost" in brief
            assert "keepuntagged" in brief
            assert brief.index("signalpost") < brief.index("keepuntagged")
            worker = await call(
                session,
                "search_context",
                project_id=project_id,
                query="noisepost",
                agent_id="impl-1",
            )
            assert "noisepost" not in " ".join(contents_of(worker))
            found = await call(
                session,
                "search_context",
                project_id=project_id,
                query="signalpost",
                agent_id="impl-1",
            )
            assert "signalpost" in " ".join(contents_of(found))


def test_pause_and_resume_gate_worker_writes(tmp_path: Path):
    asyncio.run(_pause(tmp_path))


async def _pause(tmp_path: Path) -> None:
    db_path = tmp_path / "steer.db"
    with start_http_server(db_path) as server:
        async with http_mcp_session(server.mcp_url) as session:
            await call(session, "register_agent", agent_id="rev-1", role="reviewer")
            paused_project = await call(session, "create_project", goal="paused", constraints="")
            other = await call(session, "create_project", goal="running", constraints="")
            paused_id = paused_project["id"]
            other_id = other["id"]
            paused_plan = await call(
                session, "submit_plan", project_id=paused_id, tasks=[{"title": "held"}]
            )
            other_plan = await call(
                session, "submit_plan", project_id=other_id, tasks=[{"title": "free"}]
            )
            held_id = paused_plan["created_tasks"][0]["id"]
            free_id = other_plan["created_tasks"][0]["id"]

            pause = steer_post(
                server.base_url, _path("/steer/pause"), {"project_id": paused_id}, server.token
            )
            assert_steer_ok(pause)
            claim = await session.call_tool(
                "claim_task", {"task_id": held_id, "agent_id": "impl-1"}
            )
            assert_code(claim, "PAUSED")
            posted = await session.call_tool(
                "save_context",
                {
                    "project_id": paused_id,
                    "key": "during",
                    "content": "duringpause",
                    "agent_id": "impl-1",
                },
            )
            assert_code(posted, "PAUSED")
            hidden = await call(
                session,
                "search_context",
                project_id=paused_id,
                query="duringpause",
                agent_id="rev-1",
            )
            assert "duringpause" not in " ".join(contents_of(hidden))
            ready = await call(session, "list_tasks", project_id=paused_id, ready_only=True)
            assert [row["id"] for row in ready] == [held_id]
            other_claim = await call(session, "claim_task", task_id=free_id, agent_id="impl-2")
            assert other_claim["claimed_by"] == "impl-2"

            resume = steer_post(
                server.base_url, _path("/steer/resume"), {"project_id": paused_id}, server.token
            )
            assert_steer_ok(resume)
            restored = await call(session, "claim_task", task_id=held_id, agent_id="impl-1")
            assert restored["status"] == "claimed"


def test_redirect_and_override_decision_land_in_the_brief(tmp_path: Path):
    asyncio.run(_redirect(tmp_path))


async def _redirect(tmp_path: Path) -> None:
    goal = "steer the swarm"
    constraints = "one line each"
    instruction = "focus on the parser"
    db_path = tmp_path / "steer.db"
    with start_http_server(db_path) as server:
        async with http_mcp_session(server.mcp_url) as session:
            project = await call(session, "create_project", goal=goal, constraints=constraints)
            project_id = project["id"]
            created = await call(
                session,
                "record_decision",
                project_id=project_id,
                decision="DECISION_OLD_ALPHA",
                rationale="original",
                agent_id="planner",
            )
            redirected = steer_post(
                server.base_url,
                _path("/steer/redirect"),
                {"project_id": project_id, "instruction": instruction},
                server.token,
            )
            assert_steer_ok(redirected)
            brief = await read_frontier_brief(session, project_id)
            assert brief.splitlines()[:PREFIX_LINES] == brief_prefix(
                project_id, goal, constraints, steering=instruction
            )
            assert instruction in brief

            overridden = steer_post(
                server.base_url,
                _path("/steer/override-decision"),
                {
                    "project_id": project_id,
                    "decision_id": created["id"],
                    "decision": "DECISION_NEW_BETA",
                    "rationale": "human override",
                },
                server.token,
            )
            assert_steer_ok(overridden)
            rows = await list_decision_rows(session, project_id)
            assert len(rows) == 1
            assert rows[0]["id"] == created["id"]
            assert rows[0]["decision"] == "DECISION_NEW_BETA"
            updated = await read_frontier_brief(session, project_id)
            assert "DECISION_NEW_BETA" in updated
            assert "DECISION_OLD_ALPHA" not in updated
            assert updated.splitlines()[4] == f"steering: {instruction}"


def test_reopen_slice_clears_early_stop(tmp_path: Path):
    asyncio.run(_reopen(tmp_path))


async def _reopen(tmp_path: Path) -> None:
    db_path = tmp_path / "steer.db"
    with start_http_server(db_path) as server:
        async with http_mcp_session(server.mcp_url) as session:
            project = await call(session, "create_project", goal="reopen", constraints="")
            project_id = project["id"]
            plan = await call(
                session,
                "submit_plan",
                project_id=project_id,
                tasks=[{"title": "stopped"}, {"title": "other"}],
            )
            stopped = plan["created_tasks"][0]["id"]
            other = plan["created_tasks"][1]["id"]
            await call(session, "claim_task", task_id=stopped, agent_id="impl-1")
            for _ in range(EARLY_STOP_K):
                failed = await call(
                    session,
                    "run_checks",
                    task_id=stopped,
                    command='python -c "import sys; sys.exit(1)"',
                    cwd=str(tmp_path),
                )
                assert failed["passed"] is False
            tasks = await call(session, "list_tasks", project_id=project_id)
            assert task_by_id(tasks, stopped)["status"] == EARLY_STOPPED_STATUS
            blocked = await session.call_tool(
                "claim_task", {"task_id": stopped, "agent_id": "impl-2"}
            )
            assert_code(blocked, EARLY_STOP)

            reopened = steer_post(
                server.base_url,
                _path("/steer/reopen-slice"),
                {"project_id": project_id, "task_id": stopped},
                server.token,
            )
            assert_steer_ok(reopened)
            tasks = await call(session, "list_tasks", project_id=project_id)
            assert task_by_id(tasks, stopped)["status"] != EARLY_STOPPED_STATUS
            ready = await call(session, "list_tasks", project_id=project_id, ready_only=True)
            assert stopped in [row["id"] for row in ready]
            assert other in [row["id"] for row in ready]
            taken = await call(session, "claim_task", task_id=stopped, agent_id="impl-2")
            assert taken["claimed_by"] == "impl-2"
            assert taken["status"] == "claimed"


def test_steering_spec_lists_the_six_write_endpoints():
    paths = [endpoint["path"] for endpoint in SPEC["endpoints"]]
    assert paths == [
        "/steer/tag",
        "/steer/pause",
        "/steer/resume",
        "/steer/redirect",
        "/steer/override-decision",
        "/steer/reopen-slice",
    ]
    assert all(endpoint["method"] == "POST" for endpoint in SPEC["endpoints"])
    assert SPEC["dashboard"]["path"] == "/"
    assert "FORGESWARM_STEER_TOKEN" in json.dumps(SPEC)
