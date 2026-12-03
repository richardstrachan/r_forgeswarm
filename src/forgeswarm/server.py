"""ForgeSwarm MCP server entrypoint.

Builds the FastMCP app, wires the SQLite store into every tool/resource/
prompt group, and runs over stdio (default) or streamable HTTP.
"""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path
from typing import Optional

from mcp.server.fastmcp import FastMCP

from . import prompts, resources, steering
from .federation import ConfigError, FedConfig, Federation, bind, load_config
from .store import Store
from .tools import (
    checks,
    context,
    discussion,
    governance,
    planning,
    retro,
    review,
    routing,
    tasks,
    templates,
)

INSTRUCTIONS = """ForgeSwarm coordinates multiple AI agents doing software engineering work.

Typical flow:
1. register_agent (pick a stable agent_id, use it everywhere).
2. A planner calls create_project + submit_plan to build the task graph.
3. Workers loop: list_tasks(ready_only=true) -> claim_task -> get_briefing ->
   do the work (save_context / record_decision / run_checks) -> submit_for_review.
4. A different agent reviews via get_review_queue + post_review; 'request_changes'
   sends the task back to its author automatically with the feedback attached.
5. Disagreements go through open_discussion / post_to_discussion /
   resolve_discussion — the resolution becomes a binding recorded decision.
6. get_task_graph / get_retrospective / the swarm:// resources show live
   project state and swarm performance at any time.
7. get_frontier_brief is the bounded worker summary. Unverified posts stay
   hidden until run_checks passes for that task. complete_task and
   post_review(approve) require that passing check on the current iteration.
8. On HTTP, humans steer with FORGESWARM_STEER_TOKEN at /steer/* . GET /
   is the console.
"""


def create_server(
    db_path: Optional[Path] = None,
    host: str = "127.0.0.1",
    port: int = 8765,
    federation: Optional[FedConfig] = None,
) -> FastMCP:
    config = federation if federation is not None else load_config("http")
    store = Store(db_path)
    runtime = Federation(store, config)
    bind(runtime)
    security = config.mcp_security()
    mcp_kwargs = {}
    if security is not None:
        mcp_kwargs["transport_security"] = security
    mcp = FastMCP(
        "ForgeSwarm", instructions=INSTRUCTIONS, host=host, port=port, **mcp_kwargs
    )
    planning.register(mcp, store)
    governance.register(mcp, store)
    tasks.register(mcp, store)
    context.register(mcp, store)
    review.register(mcp, store)
    checks.register(mcp, store)
    discussion.register(mcp, store)
    templates.register(mcp, store)
    retro.register(mcp, store)
    resources.register(mcp, store)
    prompts.register(mcp, store)
    routing.register(mcp, store)
    steering.register(mcp, store)
    if config.mode != "off":
        from .tools.federation import register as register_federation

        register_federation(mcp, runtime)
    runtime.install_gate(mcp)
    return mcp


def main() -> None:
    parser = argparse.ArgumentParser(
        prog="forgeswarm",
        description="ForgeSwarm MCP server: multi-agent engineering orchestration.",
    )
    parser.add_argument(
        "--transport",
        choices=["stdio", "http"],
        default="stdio",
        help="stdio for local clients (default), http for a shared swarm endpoint.",
    )
    parser.add_argument("--host", default="127.0.0.1", help="HTTP bind host.")
    parser.add_argument("--port", type=int, default=8765, help="HTTP bind port.")
    parser.add_argument(
        "--db",
        type=Path,
        default=None,
        help="SQLite db path (default: ~/.forgeswarm/forgeswarm.db or $FORGESWARM_DB).",
    )
    parser.add_argument(
        "--steer-token-file",
        type=Path,
        default=None,
        help="File containing the steering bearer token. Falls back to"
        " FORGESWARM_STEER_TOKEN_FILE, then FORGESWARM_STEER_TOKEN.",
    )
    args = parser.parse_args()

    # Capture the token, then drop it from os.environ so later children do not
    # inherit it. The original process image can still be read by the same UID
    # via /proc/<pid>/environ; dropping privileges is not available here.
    file_arg = str(args.steer_token_file) if args.steer_token_file else None
    steering.configure_token(steering.resolve_token(file_arg))
    os.environ.pop("FORGESWARM_STEER_TOKEN", None)
    try:
        config = load_config(args.transport)
    except ConfigError as exc:
        sys.stderr.write(exc.line + "\n")
        raise SystemExit(2) from None

    mcp = create_server(db_path=args.db, host=args.host, port=args.port, federation=config)
    if args.transport == "http":
        from .fedhttp import serve_http

        serve_http(mcp)
    else:
        mcp.run(transport="stdio")


if __name__ == "__main__":
    main()
