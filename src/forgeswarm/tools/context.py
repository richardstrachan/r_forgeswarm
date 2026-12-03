"""Shared context tools: the swarm's blackboard, decision log, and briefings."""

from __future__ import annotations

from typing import Optional

from mcp.server.fastmcp import FastMCP

from ..models import Briefing, ContextEntry, Decision
from ..store import Store


def register(mcp: FastMCP, store: Store) -> None:
    @mcp.tool()
    def save_context(
        project_id: int,
        key: str,
        content: str,
        tags: Optional[list[str]] = None,
        agent_id: str = "",
        task_id: Optional[int] = None,
    ) -> ContextEntry:
        """Write a fact to the shared blackboard so every agent can find it.

        Use stable, descriptive keys ('api-schema', 'auth-flow'); writing the
        same key again updates it. Tag entries with 'task-<id>' to make them
        show up in that task's briefing, and pass task_id so a later passing
        run_checks can verify the post. Tag 'failed-approach' records a
        failed attempt. Identical type+content posts dedup to the existing id.
        """
        return store.save_context(
            project_id, key=key, content=content, tags=tags, author=agent_id, task_id=task_id
        )

    @mcp.tool()
    def search_context(
        project_id: int, query: str = "", limit: int = 20, agent_id: str = ""
    ) -> list[ContextEntry]:
        """Search the shared blackboard by substring over keys, content, and tags.

        An empty query returns the most recently updated entries. Workers only
        see posts verified by a passing run_checks, and never posts tagged
        noise. Reviewer and admin agents also see unverified posts.
        """
        return store.search_context_for(
            project_id, query=query, limit=limit, agent_id=agent_id
        )

    @mcp.tool()
    def record_decision(
        project_id: int, decision: str, rationale: str = "", agent_id: str = ""
    ) -> Decision:
        """Log an architectural/engineering decision so the swarm stops re-litigating it.

        Decisions appear in every briefing. Record the WHY in `rationale` —
        future agents only see what is written here.
        """
        return store.record_decision(project_id, decision=decision, rationale=rationale, author=agent_id)

    @mcp.tool()
    def list_decisions(project_id: int) -> list[Decision]:
        """Return the project's decision log, oldest first.

        Human overrides update a row in place; the id stays the same.
        """
        return store.list_decisions(project_id)

    @mcp.tool()
    def get_frontier_brief(project_id: int) -> str:
        """Return the cache-stable worker brief for this project.

        The first six lines (header, project id, goal, constraints, steering,
        separator) do not change when new posts are verified. Decisions and
        the five most recent verified failed approaches are kept ahead of
        other context. The brief is at most 80 lines and 2000 tokens.
        Unverified posts, noise, and discussion transcripts are omitted.
        """
        return store.frontier_brief(project_id)

    @mcp.tool()
    def get_briefing(task_id: int) -> Briefing:
        """Get an onboarding packet for a task: everything needed to start cold.

        Bundles the project goal and constraints, the task itself, summaries of
        its completed dependencies, all recorded decisions, related shared
        context, and reviewer feedback from earlier iterations. Call this right
        after claim_task, and again after a review requests changes.
        """
        return store.get_briefing(task_id)
