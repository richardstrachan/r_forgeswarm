"""Live multi-agent benchmark.

Drives ``N >= 2`` HTTP agents through claim, artifact put, checks, review,
and promote. Coordination uses only the HTTP MCP endpoint.
"""

from __future__ import annotations

import argparse
import asyncio
import base64
import json
import time
from pathlib import Path

from .v3 import LEDGER_UNITS

_UNITS = LEDGER_UNITS["task"] + LEDGER_UNITS["artifact"] + LEDGER_UNITS["review"]


def run_live_bench(db_path: Path, *, agents: int = 2) -> dict:
    """Run ``agents`` workers against a fresh HTTP server. ``agents`` must be >= 2."""
    if agents < 2:
        raise ValueError("live bench requires N >= 2")
    return _run_cli(db_path, agents)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m forgeswarm.bench")
    parser.add_argument("--agents", type=int, default=2)
    parser.add_argument("--db", type=Path, required=True)
    parser.add_argument("--out", type=Path, default=None)
    args = parser.parse_args(argv)
    if args.agents < 2:
        raise SystemExit("live bench requires N >= 2")
    report = _run_cli(args.db, args.agents)
    text = json.dumps(report, indent=2, sort_keys=True) + "\n"
    if args.out is not None:
        args.out.write_text(text, encoding="utf-8")
    else:
        print(text, end="")
    if not report.get("ledger_ok") or report.get("gate_bypasses", 0):
        return 1
    if report.get("total_units") != report.get("expected_units"):
        return 1
    return 0


def _run_cli(db_path: Path, agents: int) -> dict:
    """Spawn the HTTP server and drive the gated loop. HTTP only."""
    import os
    import subprocess
    import sys

    import httpx

    log_path = db_path.parent / "forgeswarm-bench.log"
    log_handle = log_path.open("w", encoding="utf-8")
    env = os.environ.copy()
    env["PYTHONUNBUFFERED"] = "1"
    env["FORGESWARM_STEER_TOKEN"] = "bench-token"
    env["FORGESWARM_TEST_MODE"] = "1"
    proc = subprocess.Popen(
        [
            sys.executable, "-m", "forgeswarm",
            "--transport", "http", "--host", "127.0.0.1", "--port", "0",
            "--db", str(db_path),
        ],
        stdout=log_handle,
        stderr=subprocess.STDOUT,
        env=env,
    )
    try:
        import re

        deadline = time.time() + 20
        port = ""
        pattern = re.compile(r"http://127\.0\.0\.1:(\d+)")
        while time.time() < deadline:
            if proc.poll() is not None:
                raise RuntimeError(log_path.read_text(errors="replace")[-2000:])
            match = pattern.search(log_path.read_text(encoding="utf-8", errors="replace"))
            if match:
                port = match.group(1)
                break
            time.sleep(0.05)
        else:
            raise RuntimeError("server did not listen")
        base = f"http://127.0.0.1:{port}/mcp"
        ready = time.time() + 5
        while time.time() < ready:
            try:
                httpx.get(base, timeout=0.5)
                break
            except httpx.HTTPError:
                time.sleep(0.05)
        return asyncio.run(_drive(base, db_path, agents))
    finally:
        log_handle.close()
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)


async def _drive(mcp_url: str, db_path: Path, agents: int) -> dict:
    from mcp import ClientSession
    from mcp.client.streamable_http import streamable_http_client

    started = time.monotonic()

    async def call(session: ClientSession, tool: str, **kwargs):
        result = await session.call_tool(tool, kwargs)
        if result.isError:
            text = "\n".join(getattr(block, "text", "") for block in result.content or [])
            raise RuntimeError(f"{tool} failed: {text[:400]}")
        structured = result.structuredContent
        if isinstance(structured, dict) and structured:
            if set(structured.keys()) == {"result"}:
                return structured["result"]
            return structured
        text = "\n".join(getattr(block, "text", "") for block in result.content or [])
        return json.loads(text)

    async with streamable_http_client(mcp_url) as (read, write, _sid):
        async with ClientSession(read, write) as session:
            await session.initialize()
            project = await call(session, "create_project", goal="bench", constraints="http")
            project_id = project["id"]
            plan = await call(
                session,
                "submit_plan",
                project_id=project_id,
                tasks=[
                    {"title": f"slice-{index}", "min_tier": "tier0", "required_caps": ["build"]}
                    for index in range(agents)
                ],
            )
            task_ids = [row["id"] for row in plan["created_tasks"]]
            for index in range(agents):
                await call(
                    session, "register_donor", agent_id=f"agent-{index}", capabilities=["build"]
                )

    async def worker(index: int) -> dict:
        agent = f"agent-{index}"
        async with streamable_http_client(mcp_url) as (read, write, _sid):
            async with ClientSession(read, write) as session:
                await session.initialize()
                claimed = await call(session, "claim_task", task_id=task_ids[index], agent_id=agent)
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
                    "passed": bool(checks.get("passed")),
                    "submission_id": submission["id"],
                    "self_rejected": bool(selfish.isError),
                }

    workers = await asyncio.gather(*[worker(index) for index in range(agents)])

    async def approve(index: int) -> dict:
        reviewer = f"agent-{(index + 1) % agents}"
        async with streamable_http_client(mcp_url) as (read, write, _sid):
            async with ClientSession(read, write) as session:
                await session.initialize()
                return await call(
                    session,
                    "post_review",
                    submission_id=workers[index]["submission_id"],
                    agent_id=reviewer,
                    verdict="approve",
                    comments="peer",
                )

    reviews = await asyncio.gather(*[approve(index) for index in range(agents)])

    async def promote(index: int) -> dict:
        async with streamable_http_client(mcp_url) as (read, write, _sid):
            async with ClientSession(read, write) as session:
                await session.initialize()
                return await call(
                    session,
                    "artifact_promote",
                    project_id=project_id,
                    ref=f"build/agent-{index}",
                    artifact_id=workers[index]["artifact_id"],
                    agent_id=f"agent-{index}",
                )

    promotions = await asyncio.gather(*[promote(index) for index in range(agents)])
    bypasses = 0
    for row in workers:
        if row["claimed_by"] != row["agent"]:
            bypasses += 1
        if not row["self_rejected"]:
            bypasses += 1
    async with streamable_http_client(mcp_url) as (read, write, _sid):
        async with ClientSession(read, write) as session:
            await session.initialize()
            ledger = await call(session, "get_ledger", project_id=project_id)
            verified = await call(session, "verify_ledger", project_id=project_id)
    return {
        "agents": agents,
        "claimed": sum(1 for row in workers if row["claimed_by"] == row["agent"]),
        "artifacts": len({row["artifact_id"] for row in workers}),
        "checks_passed": sum(1 for row in workers if row["passed"]),
        "reviews_approved": sum(1 for row in reviews if row.get("verdict") == "approve"),
        "self_reviews_rejected": sum(1 for row in workers if row["self_rejected"]),
        "promoted_refs": len({row["ref"] for row in promotions}),
        "gate_bypasses": bypasses,
        "ledger_ok": bool(verified.get("ok")),
        "ledger_entries": len(ledger["entries"]),
        "total_units": ledger["total_units"],
        "elapsed_seconds": round(time.monotonic() - started, 4),
        "expected_units": agents * _UNITS,
    }


if __name__ == "__main__":
    raise SystemExit(main())
