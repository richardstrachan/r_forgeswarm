"""v0.4 tools: probes, pull dispatch, and the routing ledger."""

from __future__ import annotations

from typing import Any, Optional

from mcp.server.fastmcp import FastMCP

from .. import v4ops
from ..store import Store
from ..v4 import DISPATCH_DEFAULT_LEASE_SECONDS


def register(mcp: FastMCP, store: Store) -> None:
    @mcp.tool()
    def start_probe(
        agent_id: str,
        secret: str,
        role: str,
        project_id: Optional[int] = None,
    ) -> dict:
        """Open a zero-trust calibration probe. Prompts hide the expected answers.

        `role` is planner, implementer, or reviewer. Probes do not spend donor
        quota. One open probe at a time; a failed attempt waits out its cooldown.
        """
        return v4ops.start_probe(
            store, agent_id, secret, role, project_id=project_id
        )

    @mcp.tool()
    def submit_probe(
        probe_id: int, agent_id: str, secret: str, answers: Any
    ) -> dict:
        """Grade a probe. Invalid answers leave it open; a late submit expires it."""
        return v4ops.submit_probe(store, probe_id, agent_id, secret, answers)

    @mcp.tool()
    def get_probe(probe_id: int) -> dict:
        """Read a probe's status. Expected answers are not included."""
        return v4ops.get_probe(store, probe_id)

    @mcp.tool()
    def claim_next_task(
        agent_id: str,
        project_id: int,
        lease_seconds: int = DISPATCH_DEFAULT_LEASE_SECONDS,
    ) -> dict:
        """Claim the best ready task for a calibrated donor.

        Order is priority, then role affinity, then task id. Tier 0 may hold
        one active task. The effects match claim_task.
        """
        return v4ops.claim_next_task(store, agent_id, project_id, lease_seconds)

    @mcp.tool()
    def get_routing(
        agent_id: str = "", project_id: Optional[int] = None
    ) -> dict:
        """Return scores, calibration, pins, and the next dispatch preview."""
        ident = agent_id or ""
        return v4ops.routing_view(store, agent_id=ident, project_id=project_id)

    @mcp.tool()
    def evaluate_tiers(agent_id: str = "") -> dict:
        """Apply at most one automatic tier step per donor."""
        return v4ops.evaluate_tiers(store, agent_id or "")

    @mcp.tool()
    def verify_scores() -> dict:
        """Recompute the score chain and the donor_scores cache."""
        return v4ops.verify_scores(store)
