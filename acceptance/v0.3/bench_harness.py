"""Live multi-agent benchmark for the v0.3 oracle.

Starts a real HTTP ForgeSwarm on port 0 and drives ``N >= 2`` concurrent MCP
agents through the gated loop. Coordination uses only HTTP. This module does
not import the store and does not open the database.
"""

from __future__ import annotations

import asyncio
import base64
import json
import time
from pathlib import Path

from contract import BENCH_REPORT_KEYS, LEDGER_UNITS
from support import call, http_mcp_session, start_http_server, tool_text

_UNITS = (
    LEDGER_UNITS["task"] + LEDGER_UNITS["artifact"] + LEDGER_UNITS["review"]
)


def run_live_bench(db_path: Path, *, agents: int = 2, out_path: Path | None = None) -> dict:
    """Run ``agents`` workers. ``agents`` must be at least 2."""
    if agents < 2:
        raise ValueError("live bench requires N >= 2")
    with start_http_server(db_path) as server:
        report = asyncio.run(_bench(server.mcp_url, db_path, agents))
    missing = [key for key in BENCH_REPORT_KEYS if key not in report]
    if missing:
        raise RuntimeError(f"bench report missing {missing}")
    if out_path is not None:
        out_path.write_text(
            json.dumps(report, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
    return report


async def _bench(mcp_url: str, db_path: Path, agents: int) -> dict:
    started = time.monotonic()
    async with http_mcp_session(mcp_url) as session:
        project = await call(session, "create_project", goal="live bench", constraints="http only")
        project_id = project["id"]
        plan = await call(
            session,
            "submit_plan",
            project_id=project_id,
            tasks=[
                {
                    "title": f"slice-{index}",
                    "min_tier": "tier0",
                    "required_caps": ["build"],
                }
                for index in range(agents)
            ],
        )
        task_ids = [row["id"] for row in plan["created_tasks"]]
        for index in range(agents):
            await call(
                session,
                "register_donor",
                agent_id=f"agent-{index}",
                capabilities=["build"],
            )

    async def _worker(index: int) -> dict:
        agent = f"agent-{index}"
        async with http_mcp_session(mcp_url) as session:
            claimed = await call(
                session, "claim_task", task_id=task_ids[index], agent_id=agent
            )
            body = f"artifact-{index}\n".encode()
            put = await call(
                session,
                "artifact_put",
                project_id=project_id,
                name=f"slice-{index}.txt",
                content_b64=base64.b64encode(body).decode("ascii"),
                agent_id=agent,
            )
            checks = await call(
                session,
                "run_checks",
                task_id=task_ids[index],
                command="python -c \"print('ok')\"",
                cwd=str(db_path.parent),
                timeout_seconds=30,
                agent_id=agent,
            )
            submission = await call(
                session,
                "submit_for_review",
                task_id=task_ids[index],
                agent_id=agent,
                content=f"sha {put['sha256']}",
            )
            selfish = await session.call_tool(
                "post_review",
                {
                    "submission_id": submission["id"],
                    "agent_id": agent,
                    "verdict": "approve",
                    "comments": "self",
                },
            )
            return {
                "agent": agent,
                "claimed_by": claimed["claimed_by"],
                "artifact_id": put["id"],
                "sha256": put["sha256"],
                "checks_passed": bool(checks.get("passed")),
                "submission_id": submission["id"],
                "self_rejected": bool(selfish.isError),
                "self_text": tool_text(selfish)[:200],
            }

    workers = await asyncio.gather(*[_worker(index) for index in range(agents)])

    async def _approve(index: int) -> dict:
        reviewer = f"agent-{(index + 1) % agents}"
        async with http_mcp_session(mcp_url) as session:
            return await call(
                session,
                "post_review",
                submission_id=workers[index]["submission_id"],
                agent_id=reviewer,
                verdict="approve",
                comments="peer",
            )

    reviews = await asyncio.gather(*[_approve(index) for index in range(agents)])

    async def _promote(index: int) -> dict:
        agent = f"agent-{index}"
        async with http_mcp_session(mcp_url) as session:
            return await call(
                session,
                "artifact_promote",
                project_id=project_id,
                ref=f"build/agent-{index}",
                artifact_id=workers[index]["artifact_id"],
                agent_id=agent,
            )

    promotions = await asyncio.gather(*[_promote(index) for index in range(agents)])
    async with http_mcp_session(mcp_url) as session:
        ledger = await call(session, "get_ledger", project_id=project_id)
        verified = await call(session, "verify_ledger", project_id=project_id)

    bypasses = 0
    for worker in workers:
        if worker["claimed_by"] != worker["agent"]:
            bypasses += 1
        if not worker["self_rejected"]:
            bypasses += 1
    report = {
        "agents": agents,
        "claimed": sum(1 for worker in workers if worker["claimed_by"] == worker["agent"]),
        "artifacts": len({worker["sha256"] for worker in workers}),
        "checks_passed": sum(1 for worker in workers if worker["checks_passed"]),
        "reviews_approved": sum(1 for review in reviews if review.get("verdict") == "approve"),
        "self_reviews_rejected": sum(1 for worker in workers if worker["self_rejected"]),
        "promoted_refs": len({row["ref"] for row in promotions}),
        "ledger_ok": bool(verified.get("ok")),
        "ledger_entries": len(ledger["entries"]),
        "total_units": ledger["total_units"],
        "gate_bypasses": bypasses,
        "elapsed_seconds": round(time.monotonic() - started, 4),
    }
    if report["total_units"] != agents * _UNITS:
        raise RuntimeError(
            f"ledger units {report['total_units']} != {agents * _UNITS}: {ledger['entries']}"
        )
    if report["ledger_entries"] != agents * 3:
        raise RuntimeError(f"expected {agents * 3} ledger rows, got {report['ledger_entries']}")
    if bypasses:
        raise RuntimeError(f"gate bypasses: {workers}")
    return report
