"""Planning tools: turn an engineering goal into a project with a task graph."""

from __future__ import annotations

import json
from typing import Optional

from mcp.server.fastmcp import FastMCP
from pydantic import BaseModel, Field, field_validator

from ..models import Project, Task
from ..store import Store, StoreError


class PlannedTask(BaseModel):
    """One task in a submitted plan."""

    title: str
    description: str = ""
    role: str = Field(default="any", description="Suggested role: planner/implementer/reviewer/any.")
    priority: int = Field(default=2, ge=1, le=3, description="1 = highest, 3 = lowest.")
    depends_on: list[int] = Field(
        default_factory=list,
        description="Zero-based indexes of earlier tasks IN THIS PLAN that must finish first.",
    )
    min_tier: Optional[str] = Field(
        default=None,
        description="Optional donor tier floor: tier0, tier1, or tier2. Omit for no tier gate.",
    )
    required_caps: list[str] = Field(
        default_factory=list,
        description="Capabilities a donor must have to claim this task.",
    )

    @field_validator("depends_on", mode="before")
    @classmethod
    def _coerce_depends_on(cls, v):
        """Some clients send this as a JSON-encoded string (e.g. "[0]") or a bare index."""
        if v is None:
            return []
        if isinstance(v, str):
            v = v.strip()
            v = json.loads(v) if v else []
        if isinstance(v, (int, str)):
            v = [v]
        return [int(x) for x in v]


def register(mcp: FastMCP, store: Store) -> None:
    @mcp.tool()
    def create_project(
        goal: str,
        constraints: str = "",
        mission_token_cap: Optional[int] = None,
        mission_call_cap: Optional[int] = None,
    ) -> Project:
        """Register a new engineering goal and get a project id.

        Call this once per goal, then decompose it with submit_plan.
        `constraints` holds non-negotiables (stack, deadline, style rules)
        that every agent should respect. `mission_token_cap` and
        `mission_call_cap` limit metered writes (save_context content and
        record_decision text). Omit either cap for unlimited.
        """
        return store.create_project(
            goal=goal,
            constraints=constraints,
            mission_token_cap=mission_token_cap,
            mission_call_cap=mission_call_cap,
        )

    @mcp.tool()
    def submit_plan(
        project_id: int, tasks: list[PlannedTask], agent_id: str = ""
    ) -> dict:
        """Decompose a project goal into a dependency-ordered task graph in one call.

        `depends_on` entries are zero-based indexes into the `tasks` list itself
        (task 2 depending on [0, 1] waits for the first two tasks). Returns the
        created tasks with their real ids; agents then claim ready tasks with
        claim_task.
        """
        created: list[Task] = []
        for i, t in enumerate(tasks):
            deps = []
            for idx in t.depends_on:
                if not 0 <= idx < i:
                    raise StoreError(
                        f"Task #{i} ('{t.title}') depends on index {idx}, which must refer"
                        " to an EARLIER task in this plan (0-based)."
                    )
                deps.append(created[idx].id)
            created.append(
                store.create_task(
                    project_id=project_id,
                    title=t.title,
                    description=t.description,
                    role=t.role,
                    priority=t.priority,
                    depends_on=deps,
                    min_tier=t.min_tier,
                    required_caps=t.required_caps,
                    planned_by=agent_id or "",
                )
            )
        return {
            "project_id": project_id,
            "created_tasks": [{"id": t.id, "title": t.title, "depends_on": t.depends_on} for t in created],
        }

    @mcp.tool()
    def list_projects() -> list[Project]:
        """List all projects in this swarm with their status."""
        return store.list_projects()

    @mcp.tool()
    def register_agent(
        agent_id: str,
        role: str = "any",
        capabilities: str = "",
        token_cap: Optional[int] = None,
        call_cap: Optional[int] = None,
    ) -> dict:
        """Introduce yourself to the swarm. Call once at startup.

        Pick a stable, unique agent_id (e.g. 'impl-1', 'reviewer-claude') and
        use the same id in every later call: claims, submissions and reviews
        are attributed to it, and self-review is rejected based on it.
        `token_cap` and `call_cap` bound this agent's metered writes. Omit
        either cap for unlimited.
        """
        agent = store.register_agent(
            agent_id, role=role, capabilities=capabilities, token_cap=token_cap, call_cap=call_cap
        )
        others = [a.model_dump() for a in store.list_agents() if a.id != agent_id]
        return {"registered": agent.model_dump(), "other_agents": others}
