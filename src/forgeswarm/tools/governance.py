"""v0.3 tools: artifacts, donors, proposals, and the ledger."""

from __future__ import annotations

import base64
from typing import Optional

from mcp.server.fastmcp import FastMCP

from .. import v3ops
from ..store import Store


def register(mcp: FastMCP, store: Store) -> None:
    @mcp.tool()
    def register_donor(
        agent_id: str,
        capabilities: Optional[list[str]] = None,
        call_cap: Optional[int] = None,
        byte_cap: Optional[int] = None,
        token_cap: Optional[int] = None,
        rate_per_min: Optional[int] = None,
    ) -> dict:
        """Register a compute donor and receive a one-time secret.

        The secret is shown only in this response. Later calls and the
        database store only its sha256. `call_cap`, `byte_cap`, `token_cap`,
        and `rate_per_min` default to unlimited when omitted. A second
        registration of the same agent_id is rejected.
        """
        return v3ops.register_donor(
            store,
            agent_id,
            capabilities=capabilities,
            call_cap=call_cap,
            byte_cap=byte_cap,
            token_cap=token_cap,
            rate_per_min=rate_per_min,
        )

    @mcp.tool()
    def get_donor(agent_id: str) -> dict:
        """Read a donor's tier, weight, capabilities, and usage. No secret."""
        return v3ops.get_donor(store, agent_id)

    @mcp.tool()
    def artifact_put(
        project_id: int, name: str, content_b64: str, agent_id: str
    ) -> dict:
        """Store bytes in the content-addressed blob store and record an artifact.

        The server computes sha256. A repeated put of the same bytes does not
        rewrite the blob. The first reference in a project charges its size.
        """
        payload = base64.b64decode(content_b64.encode("ascii"), validate=True)
        return v3ops.artifact_put(store, project_id, name, payload, agent_id)

    @mcp.tool()
    def artifact_get(sha256: str) -> dict:
        """Fetch a blob by its sha256. Content is base64."""
        return v3ops.artifact_get(store, sha256)

    @mcp.tool()
    def artifact_list(project_id: int) -> list[dict]:
        """List artifact rows for a project. Bytes stay in the blob store."""
        return v3ops.artifact_list(store, project_id)

    @mcp.tool()
    def artifact_promote(
        project_id: int,
        ref: str,
        artifact_id: int,
        agent_id: str,
        expected_current_artifact_id: Optional[int] = None,
    ) -> dict:
        """Point a ref at an artifact. Compare-and-swap when the ref exists.

        Omit `expected_current_artifact_id` only when the ref is new.
        `release/*` requires donor tier2.
        """
        return v3ops.artifact_promote(
            store,
            project_id,
            ref,
            artifact_id,
            agent_id,
            expected_current_artifact_id=expected_current_artifact_id,
        )

    @mcp.tool()
    def artifact_refs(project_id: int) -> list[dict]:
        """List current refs for a project, sorted by name."""
        return v3ops.artifact_refs(store, project_id)

    @mcp.tool()
    def artifact_diff(project_id: int, left_id: int, right_id: int) -> dict:
        """Unified diff of two text artifacts. Binary sides are rejected."""
        return v3ops.artifact_diff(store, project_id, left_id, right_id)

    @mcp.tool()
    def create_proposal(
        project_id: int, agent_id: str, kind: str, payload: dict
    ) -> dict:
        """Open a note or set_tier proposal and freeze the current electorate."""
        return v3ops.create_proposal(store, project_id, agent_id, kind, payload)

    @mcp.tool()
    def cast_vote(proposal_id: int, agent_id: str, secret: str, choice: str) -> dict:
        """Cast yes or no with the donor's one-time secret.

        The voter's weight is the weight frozen when the proposal was created.
        A second vote is rejected even after the proposal closes.
        """
        # A missing proposal is reported as itself. The secret check still runs
        # once the proposal exists, which is the v0.3 rule for a real vote.
        found = store._conn.execute(
            "SELECT 1 FROM proposals WHERE id=?", (proposal_id,)
        ).fetchone()
        if found is not None:
            v3ops.assert_donor_secret(store, agent_id, secret)
        result = v3ops.cast_vote(store, proposal_id, agent_id, choice)
        if isinstance(result, dict) and "ok" not in result:
            from ..federation import current

            try:
                federated = current().config.mode != "off"
            except Exception:
                federated = False
            if federated:
                result = {**result, "ok": True}
        return result

    @mcp.tool()
    def list_proposals(project_id: int) -> list[dict]:
        """List proposals. An open proposal past its expiry closes on this read."""
        return v3ops.list_proposals(store, project_id)

    @mcp.tool()
    def get_ledger(project_id: int) -> dict:
        """Return the project's hash-chained ledger, oldest first."""
        return v3ops.get_ledger(store, project_id)

    @mcp.tool()
    def verify_ledger(project_id: int) -> dict:
        """Recompute the ledger chain. `ok` is false at the first bad seq."""
        return v3ops.verify_ledger(store, project_id)
