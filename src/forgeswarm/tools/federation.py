"""v0.5 MCP tools. Registered only when federation mode is not off."""

from __future__ import annotations

from typing import Optional

from mcp.server.fastmcp import FastMCP

from ..federation import Federation, principal_now


def register(mcp: FastMCP, runtime: Federation) -> None:
    @mcp.tool()
    def enroll_donor(
        invite_token: str,
        agent_id: str,
        capabilities: Optional[list[str]] = None,
    ) -> dict:
        """Enroll with a one-time invite token and receive a donor signing secret."""
        body: dict = {"invite_token": invite_token, "agent_id": agent_id}
        if capabilities is not None:
            body["capabilities"] = capabilities
        return runtime.enroll(body)

    @mcp.tool()
    def get_lease(task_id: int, agent_id: str) -> dict:
        """Mint a fresh signed lease for a task this principal already holds."""
        return runtime.get_lease(task_id, agent_id, principal_now())

    @mcp.tool()
    def get_federation() -> dict:
        """Public federation status: mode, donor counts, and the event head."""
        return runtime.public_state()

    @mcp.tool()
    def verify_federation_log() -> dict:
        """Recompute the federation event chain."""
        return runtime.verify_log()

    @mcp.tool()
    def create_invite(
        expires_in_seconds: Optional[int] = None,
        max_uses: Optional[int] = None,
        initial_tier: Optional[str] = None,
        capabilities: Optional[list[str]] = None,
        quota: Optional[dict] = None,
        agent_id: Optional[str] = None,
        note: Optional[str] = None,
    ) -> dict:
        """Steward: create an invite. The token is returned once."""
        body: dict = {}
        if expires_in_seconds is not None:
            body["expires_in_seconds"] = expires_in_seconds
        if max_uses is not None:
            body["max_uses"] = max_uses
        if initial_tier is not None:
            body["initial_tier"] = initial_tier
        if capabilities is not None:
            body["capabilities"] = capabilities
        if quota is not None:
            body["quota"] = quota
        if agent_id is not None:
            body["agent_id"] = agent_id
        if note is not None:
            body["note"] = note
        return runtime.create_invite(body)

    @mcp.tool()
    def list_invites(include_inactive: bool = False) -> dict:
        """Steward: list invites. Inactive rows are omitted unless requested."""
        return runtime.list_invites(bool(include_inactive))

    @mcp.tool()
    def revoke_invite(invite_id: int, reason: str = "") -> dict:
        """Steward: revoke an invite. Repeating the call is idempotent."""
        return runtime.revoke_invite(invite_id, reason)

    @mcp.tool()
    async def revoke_donor(agent_id: str, mode: str = "revoke", reason: str = "") -> dict:
        """Steward: revoke or quarantine a federated donor and release leases."""
        return await runtime.revoke_donor(agent_id, mode, reason)

    @mcp.tool()
    async def restore_donor(agent_id: str, reason: str = "") -> dict:
        """Steward: return a quarantined donor to active. Revoked donors stay revoked."""
        return await runtime.restore_donor(agent_id, reason)
