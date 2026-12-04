"""SQLite persistence layer for ForgeSwarm.

State lives on disk (WAL mode) so that:
- multiple agents connecting over stdio (each spawns its own server process)
  still share one swarm state;
- long-running engineering work survives crashes and restarts;
- task claiming is atomic (a single conditional UPDATE), so two agents can
  never claim the same task.
"""

from __future__ import annotations

import json
import os
import sqlite3
import threading
from contextlib import contextmanager
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Iterator, Optional

from . import v3ops
from .brief import one_line, render_frontier_brief
from .clock import domain_clock
from .limits import (
    BUDGET_EXCEEDED,
    CHECK_REQUIRED,
    CONTEXT_TYPE,
    DECISION_TYPE,
    EARLY_STOP,
    EARLY_STOP_K,
    EARLY_STOPPED_STATUS,
    FAILED_APPROACH_TAG,
    HIGH_SIGNAL_TAG,
    INSPECTOR_ROLES,
    NOISE_TAG,
    PAUSED,
    RECENT_FAILED_APPROACHES,
    coded,
)
from .models import (
    Agent,
    Briefing,
    CheckRun,
    ContextEntry,
    Decision,
    Discussion,
    DiscussionPost,
    Project,
    Review,
    Submission,
    Task,
)
from .tokens import count_tokens, payload_key
from .v3 import LEDGER_UNITS, TIER_WEIGHTS, V3_SCHEMA, install_immutability_triggers
from .federation import install_v05_schema
from .v4 import V4_SCHEMA, install_v4_triggers

DEFAULT_LEASE_SECONDS = 900

_SCHEMA = """
CREATE TABLE IF NOT EXISTS projects (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    goal TEXT NOT NULL,
    constraints TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'active',
    created_at TEXT NOT NULL,
    mission_token_cap INTEGER,
    mission_call_cap INTEGER,
    tokens_used INTEGER NOT NULL DEFAULT 0,
    calls_used INTEGER NOT NULL DEFAULT 0,
    paused INTEGER NOT NULL DEFAULT 0,
    steering TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS tasks (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id INTEGER NOT NULL REFERENCES projects(id),
    title TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    role TEXT NOT NULL DEFAULT 'any',
    priority INTEGER NOT NULL DEFAULT 2,
    status TEXT NOT NULL DEFAULT 'open',
    claimed_by TEXT,
    lease_expires_at TEXT,
    iteration INTEGER NOT NULL DEFAULT 0,
    summary TEXT NOT NULL DEFAULT '',
    artifacts TEXT NOT NULL DEFAULT '[]',
    check_failures INTEGER NOT NULL DEFAULT 0,
    approach_failures INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS task_deps (
    task_id INTEGER NOT NULL REFERENCES tasks(id),
    depends_on INTEGER NOT NULL REFERENCES tasks(id),
    PRIMARY KEY (task_id, depends_on)
);
CREATE TABLE IF NOT EXISTS context (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id INTEGER NOT NULL REFERENCES projects(id),
    key TEXT NOT NULL,
    content TEXT NOT NULL,
    tags TEXT NOT NULL DEFAULT '[]',
    author TEXT NOT NULL DEFAULT '',
    updated_at TEXT NOT NULL,
    task_id INTEGER REFERENCES tasks(id),
    verified INTEGER NOT NULL DEFAULT 0,
    iteration INTEGER NOT NULL DEFAULT 0,
    payload_hash TEXT,
    UNIQUE (project_id, key)
);
CREATE TABLE IF NOT EXISTS decisions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id INTEGER NOT NULL REFERENCES projects(id),
    decision TEXT NOT NULL,
    rationale TEXT NOT NULL DEFAULT '',
    author TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    payload_hash TEXT
);
CREATE TABLE IF NOT EXISTS submissions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    task_id INTEGER NOT NULL REFERENCES tasks(id),
    content TEXT NOT NULL,
    self_assessment TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'pending',
    submitted_by TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS reviews (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    submission_id INTEGER NOT NULL REFERENCES submissions(id),
    task_id INTEGER NOT NULL REFERENCES tasks(id),
    verdict TEXT NOT NULL,
    comments TEXT NOT NULL DEFAULT '',
    reviewer TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS checks (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    task_id INTEGER NOT NULL REFERENCES tasks(id),
    command TEXT NOT NULL,
    exit_code INTEGER NOT NULL,
    stdout TEXT NOT NULL DEFAULT '',
    stderr TEXT NOT NULL DEFAULT '',
    duration_seconds REAL NOT NULL DEFAULT 0,
    iteration INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS discussions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id INTEGER NOT NULL REFERENCES projects(id),
    topic TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'open',
    opened_by TEXT NOT NULL DEFAULT '',
    resolution TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    resolved_at TEXT
);
CREATE TABLE IF NOT EXISTS discussion_posts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    discussion_id INTEGER NOT NULL REFERENCES discussions(id),
    agent_id TEXT NOT NULL,
    position TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS agents (
    id TEXT PRIMARY KEY,
    role TEXT NOT NULL DEFAULT 'any',
    capabilities TEXT NOT NULL DEFAULT '',
    last_seen TEXT NOT NULL,
    token_cap INTEGER,
    call_cap INTEGER,
    tokens_used INTEGER NOT NULL DEFAULT 0,
    calls_used INTEGER NOT NULL DEFAULT 0
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_context_payload_unique
    ON context(project_id, payload_hash) WHERE payload_hash IS NOT NULL;
CREATE UNIQUE INDEX IF NOT EXISTS idx_decisions_payload_unique
    ON decisions(project_id, payload_hash) WHERE payload_hash IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_checks_task_iter ON checks(task_id, iteration, exit_code);
"""


def _now() -> str:
    return domain_clock.now()


def _lease_until(seconds: int) -> str:
    base = datetime.fromisoformat(_now())
    return (base + timedelta(seconds=seconds)).isoformat(timespec="seconds")


def default_db_path() -> Path:
    env = os.environ.get("FORGESWARM_DB")
    if env:
        return Path(env)
    return Path.home() / ".forgeswarm" / "forgeswarm.db"


class StoreError(Exception):
    """Raised for invalid operations; message is safe to surface to agents."""


class Store:
    def __init__(self, db_path: Optional[Path] = None) -> None:
        self.db_path = Path(db_path) if db_path else default_db_path()
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        # autocommit; writers opt into BEGIN IMMEDIATE so other processes block
        self._conn = sqlite3.connect(
            str(self.db_path), check_same_thread=False, isolation_level=None
        )
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.execute("PRAGMA busy_timeout=5000")
        self._conn.execute("PRAGMA foreign_keys=ON")
        with self._lock:
            self._conn.executescript(_SCHEMA)
            self._migrate()
        self._restrict_db_files()

    def close(self) -> None:
        self._conn.close()

    def _migrate(self) -> None:
        """Add v0.2 columns when opening a database created by v0.1."""

        def add(table: str, name: str, ddl: str) -> None:
            have = {row[1] for row in self._conn.execute(f"PRAGMA table_info({table})")}
            if name not in have:
                self._conn.execute(f"ALTER TABLE {table} ADD COLUMN {name} {ddl}")

        add("projects", "mission_token_cap", "INTEGER")
        add("projects", "mission_call_cap", "INTEGER")
        add("projects", "tokens_used", "INTEGER NOT NULL DEFAULT 0")
        add("projects", "calls_used", "INTEGER NOT NULL DEFAULT 0")
        add("projects", "paused", "INTEGER NOT NULL DEFAULT 0")
        add("projects", "steering", "TEXT NOT NULL DEFAULT ''")
        add("tasks", "check_failures", "INTEGER NOT NULL DEFAULT 0")
        add("tasks", "approach_failures", "INTEGER NOT NULL DEFAULT 0")
        add("context", "task_id", "INTEGER")
        add("context", "verified", "INTEGER NOT NULL DEFAULT 0")
        add("context", "iteration", "INTEGER NOT NULL DEFAULT 0")
        add("context", "payload_hash", "TEXT")
        add("decisions", "payload_hash", "TEXT")
        add("checks", "iteration", "INTEGER NOT NULL DEFAULT 0")
        add("agents", "token_cap", "INTEGER")
        add("agents", "call_cap", "INTEGER")
        add("agents", "tokens_used", "INTEGER NOT NULL DEFAULT 0")
        add("agents", "calls_used", "INTEGER NOT NULL DEFAULT 0")
        add("projects", "artifact_bytes", "INTEGER NOT NULL DEFAULT 0")
        add("projects", "roster_id", "INTEGER")
        add("projects", "routing_enabled", "INTEGER NOT NULL DEFAULT 0")
        add("tasks", "min_tier", "TEXT")
        add("tasks", "required_caps", "TEXT NOT NULL DEFAULT '[]'")
        add("tasks", "planned_by", "TEXT NOT NULL DEFAULT ''")
        add("tasks", "claimed_at", "TEXT")
        self._conn.executescript(V3_SCHEMA)
        install_immutability_triggers(self._conn)
        add("donors", "tier_source", "TEXT NOT NULL DEFAULT 'default'")
        self._conn.executescript(V4_SCHEMA)
        install_v4_triggers(self._conn)
        install_v05_schema(self._conn, add)
        self._conn.execute(
            "CREATE UNIQUE INDEX IF NOT EXISTS idx_context_payload_unique"
            " ON context(project_id, payload_hash) WHERE payload_hash IS NOT NULL"
        )
        self._conn.execute(
            "CREATE UNIQUE INDEX IF NOT EXISTS idx_decisions_payload_unique"
            " ON decisions(project_id, payload_hash) WHERE payload_hash IS NOT NULL"
        )

    @contextmanager
    def _immediate(self) -> Iterator[None]:
        """Write transaction that locks the database for other processes.

        ``self._lock`` serializes threads in this process. ``BEGIN IMMEDIATE``
        serializes writers in other processes so cap checks and dedup cannot
        both pass before either insert commits.
        """
        self._lock.acquire()
        try:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                yield
            except BaseException:
                self._conn.rollback()
                raise
            else:
                self._conn.commit()
                try:
                    self._conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
                except sqlite3.Error:
                    pass
        finally:
            self._lock.release()
            self._restrict_db_files()

    def _restrict_db_files(self) -> None:
        """Keep the swarm database private to the current user (POSIX)."""
        if os.name != "posix":
            return
        for path in (
            self.db_path,
            Path(str(self.db_path) + "-wal"),
            Path(str(self.db_path) + "-shm"),
        ):
            if path.exists():
                try:
                    os.chmod(path, 0o600)
                except OSError:
                    pass

    def _ensure_writable(self, project_id: int) -> None:
        row = self._conn.execute(
            "SELECT paused FROM projects WHERE id=?", (project_id,)
        ).fetchone()
        if row is None:
            raise StoreError(f"No project with id {project_id}.")
        if row["paused"]:
            raise StoreError(coded(PAUSED, f"project {project_id} is paused."))

    def _charge(self, project_id: int, agent_id: str, tokens: int) -> None:
        """Reserve one metered call. Caller holds the write transaction."""
        project = self._conn.execute(
            "SELECT mission_token_cap, mission_call_cap, tokens_used, calls_used"
            " FROM projects WHERE id=?",
            (project_id,),
        ).fetchone()
        if project is None:
            raise StoreError(f"No project with id {project_id}.")
        if (
            project["mission_call_cap"] is not None
            and project["calls_used"] + 1 > project["mission_call_cap"]
        ):
            raise StoreError(coded(
                BUDGET_EXCEEDED,
                f"mission call cap {project['mission_call_cap']} reached",
            ))
        if (
            project["mission_token_cap"] is not None
            and project["tokens_used"] + tokens > project["mission_token_cap"]
        ):
            raise StoreError(coded(
                BUDGET_EXCEEDED,
                f"mission token cap {project['mission_token_cap']} reached",
            ))
        mission_capped = (
            project["mission_call_cap"] is not None or project["mission_token_cap"] is not None
        )
        ident = agent_id.strip() if isinstance(agent_id, str) else ""
        agent = None
        if mission_capped and not ident:
            raise StoreError(coded(
                BUDGET_EXCEEDED,
                "metered writes on a capped mission require a registered agent_id",
            ))
        if ident:
            agent = self._conn.execute(
                "SELECT token_cap, call_cap, tokens_used, calls_used FROM agents WHERE id=?",
                (ident,),
            ).fetchone()
            if agent is None:
                if mission_capped:
                    raise StoreError(coded(
                        BUDGET_EXCEEDED,
                        f"agent {ident} is not registered; metered writes on a capped"
                        " mission require register_agent",
                    ))
            else:
                if agent["call_cap"] is not None and agent["calls_used"] + 1 > agent["call_cap"]:
                    raise StoreError(coded(
                        BUDGET_EXCEEDED,
                        f"agent {agent_id} call cap {agent['call_cap']} reached",
                    ))
                if (
                    agent["token_cap"] is not None
                    and agent["tokens_used"] + tokens > agent["token_cap"]
                ):
                    raise StoreError(coded(
                        BUDGET_EXCEEDED,
                        f"agent {agent_id} token cap {agent['token_cap']} reached",
                    ))
        self._conn.execute(
            "UPDATE projects SET calls_used=calls_used+1, tokens_used=tokens_used+? WHERE id=?",
            (tokens, project_id),
        )
        if agent is not None:
            self._conn.execute(
                "UPDATE agents SET calls_used=calls_used+1, tokens_used=tokens_used+? WHERE id=?",
                (tokens, ident),
            )

    def _freeze_task(self, task_id: int) -> None:
        self._conn.execute(
            "UPDATE tasks SET status=?, claimed_by=NULL, lease_expires_at=NULL, updated_at=?"
            " WHERE id=? AND status != 'done'",
            (EARLY_STOPPED_STATUS, _now(), task_id),
        )

    def _materialize_approach_stops(
        self, project_id: Optional[int] = None, task_id: Optional[int] = None
    ) -> None:
        """Freeze slices that have accumulated K failed approaches.

        The frontier brief records a longer failure history than K in one
        burst of posts. The freeze becomes visible when the board is listed
        or a worker tries to claim the slice, which is when further posts
        start returning EARLY_STOP.
        """
        query = (
            "SELECT id FROM tasks WHERE approach_failures >= ?"
            " AND status NOT IN ('done', ?)"
        )
        args: list[Any] = [EARLY_STOP_K, EARLY_STOPPED_STATUS]
        if project_id is not None:
            query += " AND project_id=?"
            args.append(project_id)
        if task_id is not None:
            query += " AND id=?"
            args.append(task_id)
        with self._immediate():
            rows = self._conn.execute(query, args).fetchall()
            for row in rows:
                self._freeze_task(row["id"])

    def has_passing_check(self, task_id: int, iteration: int) -> bool:
        row = self._conn.execute(
            "SELECT 1 FROM checks WHERE task_id=? AND iteration=? AND exit_code=0 LIMIT 1",
            (task_id, iteration),
        ).fetchone()
        return row is not None

    def assert_can_run_checks(self, task_id: int, agent_id: str = "") -> None:
        """Reject checks against another agent's live claim or an expired lease.

        A missing ``agent_id`` may still run checks on a live claim. The v0.2
        acceptance oracle calls ``run_checks`` without an agent id. An expired
        lease is never a valid target.
        """
        task = self.get_task(task_id)
        self._ensure_writable(task.project_id)
        if task.status not in ("claimed", "in_progress"):
            return
        expired = (not task.lease_expires_at) or task.lease_expires_at < _now()
        if expired:
            self._release_expired_leases()
            raise StoreError(f"Task {task_id} is not actively claimed; its lease expired.")
        if agent_id and task.claimed_by != agent_id:
            # A donor's score is attributed to the claimant, so a spoofed
            # caller cannot steal it. The check itself still runs. Plain
            # agents keep the identity gate.
            donor = self._conn.execute(
                "SELECT 1 FROM donors WHERE agent_id=?", (task.claimed_by,)
            ).fetchone()
            if donor is None:
                raise StoreError(
                    f"Task {task_id} is claimed by {task.claimed_by}, not {agent_id}."
                )

    def viewer_can_inspect(self, agent_id: str) -> bool:
        """Reviewers and admins can read unverified posts. Workers cannot."""
        if not agent_id:
            return False
        row = self._conn.execute(
            "SELECT role FROM agents WHERE id=?", (agent_id,)
        ).fetchone()
        if row is None:
            return False
        return str(row["role"]).casefold() in INSPECTOR_ROLES

    # ------------------------------------------------------------- projects

    def create_project(
        self,
        goal: str,
        constraints: str = "",
        mission_token_cap: Optional[int] = None,
        mission_call_cap: Optional[int] = None,
    ) -> Project:
        with self._immediate():
            roster = self._conn.execute("INSERT INTO roster DEFAULT VALUES")
            cur = self._conn.execute(
                "INSERT INTO projects (goal, constraints, created_at, mission_token_cap,"
                " mission_call_cap, roster_id) VALUES (?, ?, ?, ?, ?, ?)",
                (goal, constraints, _now(), mission_token_cap, mission_call_cap, roster.lastrowid),
            )
        return self.get_project(cur.lastrowid)

    def get_project(self, project_id: int) -> Project:
        row = self._conn.execute("SELECT * FROM projects WHERE id=?", (project_id,)).fetchone()
        if row is None:
            raise StoreError(f"No project with id {project_id}.")
        return Project(**dict(row))

    def list_projects(self) -> list[Project]:
        rows = self._conn.execute("SELECT * FROM projects ORDER BY id").fetchall()
        return [Project(**dict(r)) for r in rows]

    def set_project_status(self, project_id: int, status: str) -> Project:
        self.get_project(project_id)
        with self._immediate():
            self._conn.execute("UPDATE projects SET status=? WHERE id=?", (status, project_id))
        return self.get_project(project_id)

    # ---------------------------------------------------------------- tasks

    def _task_from_row(self, row: sqlite3.Row) -> Task:
        deps = [
            r["depends_on"]
            for r in self._conn.execute(
                "SELECT depends_on FROM task_deps WHERE task_id=? ORDER BY depends_on", (row["id"],)
            )
        ]
        d = dict(row)
        d["artifacts"] = json.loads(d["artifacts"])
        d["depends_on"] = deps
        d.pop("check_failures", None)
        d.pop("approach_failures", None)
        d.pop("min_tier", None)
        d.pop("required_caps", None)
        d.pop("planned_by", None)
        d.pop("claimed_at", None)
        d.pop("lease_iteration", None)
        d.pop("lease_jti", None)
        return Task(**d)

    def create_task(
        self,
        project_id: int,
        title: str,
        description: str = "",
        role: str = "any",
        priority: int = 2,
        depends_on: Optional[list[int]] = None,
        min_tier: Optional[str] = None,
        required_caps: Optional[list[str]] = None,
        planned_by: str = "",
    ) -> Task:
        self.get_project(project_id)
        self._ensure_writable(project_id)
        depends_on = depends_on or []
        for dep in depends_on:
            self.get_task(dep)
        if min_tier is not None and min_tier not in TIER_WEIGHTS:
            raise StoreError(f"min_tier must be one of {sorted(TIER_WEIGHTS)}.")
        caps = list(required_caps or [])
        now = _now()
        with self._immediate():
            cur = self._conn.execute(
                "INSERT INTO tasks (project_id, title, description, role, priority,"
                " min_tier, required_caps, planned_by, created_at, updated_at)"
                " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    project_id, title, description, role, priority, min_tier,
                    json.dumps(caps), planned_by or "", now, now,
                ),
            )
            task_id = cur.lastrowid
            for dep in depends_on:
                self._conn.execute(
                    "INSERT OR IGNORE INTO task_deps (task_id, depends_on) VALUES (?, ?)",
                    (task_id, dep),
                )
        return self.get_task(task_id)

    def get_task(self, task_id: int) -> Task:
        row = self._conn.execute("SELECT * FROM tasks WHERE id=?", (task_id,)).fetchone()
        if row is None:
            raise StoreError(f"No task with id {task_id}.")
        return self._task_from_row(row)

    def _release_expired_leases_sql(self) -> None:
        """Caller holds the write transaction.

        An expired claim records one abandon penalty for a registered donor
        before the row returns to the board. The penalty commits with the
        release; a later error must not roll that observation back.
        """
        from . import v4ops

        now = _now()
        rows = self._conn.execute(
            "SELECT * FROM tasks WHERE status IN ('claimed', 'in_progress')"
            " AND lease_expires_at IS NOT NULL AND lease_expires_at < ?",
            (now,),
        ).fetchall()
        for row in rows:
            v4ops.note_abandon_locked(self, row)
        self._conn.execute(
            "UPDATE tasks SET status='open', claimed_by=NULL, lease_expires_at=NULL,"
            " claimed_at=NULL, updated_at=? WHERE status IN ('claimed', 'in_progress')"
            " AND lease_expires_at IS NOT NULL AND lease_expires_at < ?",
            (now, now),
        )

    def _release_expired_leases(self) -> None:
        """Tasks whose claimant stopped renewing its lease go back to open."""
        with self._immediate():
            self._release_expired_leases_sql()

    def _deps_done(self, task_id: int) -> bool:
        row = self._conn.execute(
            "SELECT COUNT(*) AS n FROM task_deps d JOIN tasks t ON t.id = d.depends_on"
            " WHERE d.task_id=? AND t.status != 'done'",
            (task_id,),
        ).fetchone()
        return row["n"] == 0

    def list_tasks(
        self,
        project_id: int,
        status: Optional[str] = None,
        ready_only: bool = False,
    ) -> list[Task]:
        self._release_expired_leases()
        self._materialize_approach_stops(project_id=project_id)
        q = "SELECT * FROM tasks WHERE project_id=?"
        args: list[Any] = [project_id]
        if status:
            q += " AND status=?"
            args.append(status)
        q += " ORDER BY priority, id"
        tasks = [self._task_from_row(r) for r in self._conn.execute(q, args)]
        if ready_only:
            tasks = [t for t in tasks if t.status == "open" and self._deps_done(t.id)]
        return tasks

    def claim_task(
        self, task_id: int, agent_id: str, lease_seconds: int = DEFAULT_LEASE_SECONDS
    ) -> Task:
        self._release_expired_leases()
        self._materialize_approach_stops(task_id=task_id)
        task = self.get_task(task_id)
        self._ensure_writable(task.project_id)
        if task.status == EARLY_STOPPED_STATUS:
            raise StoreError(coded(
                EARLY_STOP, f"task {task_id} is frozen until a human reopens it."
            ))
        if task.status != "open":
            raise StoreError(
                f"Task {task_id} is '{task.status}'"
                + (f" (claimed by {task.claimed_by})." if task.claimed_by else ".")
            )
        if not self._deps_done(task_id):
            pending = [d for d in task.depends_on if self.get_task(d).status != "done"]
            raise StoreError(f"Task {task_id} is not ready: dependencies {pending} are not done.")
        lease = _lease_until(lease_seconds)
        ident = agent_id.strip() if isinstance(agent_id, str) else ""
        claimant = ident or agent_id
        frozen_claim = False
        with self._immediate():
            self._release_expired_leases_sql()
            current = self._conn.execute(
                "SELECT * FROM tasks WHERE id=?", (task_id,)
            ).fetchone()
            if current is None:
                raise StoreError(f"No task with id {task_id}.")
            project = self._conn.execute(
                "SELECT paused, mission_token_cap, mission_call_cap FROM projects WHERE id=?",
                (current["project_id"],),
            ).fetchone()
            if project is None:
                raise StoreError(f"No project with id {current['project_id']}.")
            if project["paused"]:
                raise StoreError(coded(
                    PAUSED, f"project {current['project_id']} is paused."
                ))
            if (
                current["status"] == EARLY_STOPPED_STATUS
                or current["approach_failures"] >= EARLY_STOP_K
            ):
                if current["status"] != EARLY_STOPPED_STATUS:
                    self._freeze_task(task_id)
                frozen_claim = True
            else:
                frozen_claim = False
            if not frozen_claim:
                if current["status"] != "open":
                    holder = current["claimed_by"]
                    raise StoreError(
                        f"Task {task_id} is '{current['status']}'"
                        + (f" (claimed by {holder})." if holder else ".")
                    )
                if not self._deps_done(task_id):
                    pending = [
                        dep for dep in task.depends_on if self.get_task(dep).status != "done"
                    ]
                    raise StoreError(
                        f"Task {task_id} is not ready: dependencies {pending} are not done."
                    )
                mission_capped = (
                    project["mission_token_cap"] is not None
                    or project["mission_call_cap"] is not None
                )
                if mission_capped:
                    registered = None
                    if ident:
                        registered = self._conn.execute(
                            "SELECT 1 FROM agents WHERE id=?", (ident,)
                        ).fetchone()
                    if registered is None:
                        who = ident or '""'
                        raise StoreError(coded(
                            BUDGET_EXCEEDED,
                            f"agent {who} is not registered; claiming a capped mission"
                            " requires register_agent",
                        ))
                cur = self._conn.execute(
                    "UPDATE tasks SET status='claimed', claimed_by=?, lease_expires_at=?,"
                    " claimed_at=?, updated_at=? WHERE id=? AND status='open'",
                    (claimant, lease, _now(), _now(), task_id),
                )
                if cur.rowcount != 1:
                    raise StoreError(f"Task {task_id} was claimed by another agent first.")
                # Gate failures roll the claim back with the transaction.
                v3ops.enforce_claim(self, current, claimant)
        if frozen_claim:
            raise StoreError(coded(
                EARLY_STOP, f"task {task_id} is frozen until a human reopens it."
            ))
        self.touch_agent(agent_id)
        return self.get_task(task_id)

    def update_task(
        self,
        task_id: int,
        agent_id: str,
        status: Optional[str] = None,
        notes: str = "",
        lease_seconds: int = DEFAULT_LEASE_SECONDS,
    ) -> Task:
        task = self.get_task(task_id)
        if task.claimed_by and task.claimed_by != agent_id:
            raise StoreError(f"Task {task_id} is claimed by {task.claimed_by}, not {agent_id}.")
        if task.status == EARLY_STOPPED_STATUS:
            raise StoreError(coded(
                EARLY_STOP, f"task {task_id} is frozen until a human reopens it."
            ))
        self._ensure_writable(task.project_id)
        if status is not None and status not in ("claimed", "in_progress"):
            raise StoreError(
                "update_task only moves between 'claimed' and 'in_progress'."
                " Use submit_for_review or complete_task to finish a task."
            )
        # Preserve a longer remaining lease. Renewing a 3600s claim must not
        # shrink it to now + the 900s default. new_exp = max(existing, now+ttl).
        renewal = _lease_until(lease_seconds)
        existing_exp = task.lease_expires_at
        lease = existing_exp if existing_exp and existing_exp > renewal else renewal
        with self._immediate():
            self._conn.execute(
                "UPDATE tasks SET status=COALESCE(?, status), lease_expires_at=?, updated_at=?"
                " WHERE id=?",
                (status, lease, _now(), task_id),
            )
        if notes:
            self.save_context(
                task.project_id,
                key=f"task-{task_id}-notes-{_now()}",
                content=notes,
                tags=[f"task-{task_id}", "progress-note"],
                author=agent_id,
            )
        self.touch_agent(agent_id)
        return self.get_task(task_id)

    def complete_task(
        self,
        task_id: int,
        agent_id: str,
        summary: str,
        artifacts: Optional[list[str]] = None,
        require_check: bool = False,
    ) -> Task:
        """Finish a task the caller actively holds.

        The claim check, the early-stop check, and (when requested) the passing
        check for this iteration all happen in the same immediate transaction
        as the status update. ``WHERE iteration=?`` refuses a stale pass after
        ``request_changes`` bumps the iteration.
        """
        self.get_task(task_id)
        frozen = False
        with self._immediate():
            self._release_expired_leases_sql()
            row = self._conn.execute("SELECT * FROM tasks WHERE id=?", (task_id,)).fetchone()
            if row is None:
                raise StoreError(f"No task with id {task_id}.")
            if row["status"] == "done":
                raise StoreError(f"Task {task_id} is already done.")
            if row["claimed_by"] and row["claimed_by"] != agent_id:
                raise StoreError(
                    f"Task {task_id} is claimed by {row['claimed_by']}, not {agent_id}."
                )
            # Commit the freeze with this transaction, then raise outside it.
            if row["status"] == EARLY_STOPPED_STATUS or row["approach_failures"] >= EARLY_STOP_K:
                if row["status"] != EARLY_STOPPED_STATUS:
                    self._freeze_task(task_id)
                frozen = True
            else:
                frozen = False
            if not frozen:
                if (
                    row["claimed_by"] != agent_id
                    or row["status"] not in ("claimed", "in_progress")
                    or not row["lease_expires_at"]
                    or row["lease_expires_at"] < _now()
                ):
                    raise StoreError(f"Task {task_id} is not actively claimed by {agent_id}.")
                self._ensure_writable(row["project_id"])
                iteration = int(row["iteration"])
                if require_check and not self.has_passing_check(task_id, iteration):
                    raise StoreError(coded(
                        CHECK_REQUIRED,
                        "complete_task requires a passing run_checks on the current iteration.",
                    ))
                hook = getattr(self, "_before_terminal_write", None)
                if hook is not None:
                    hook()
                cur = self._conn.execute(
                    "UPDATE tasks SET status='done', summary=?, artifacts=?,"
                    " lease_expires_at=NULL, updated_at=? WHERE id=? AND iteration=?"
                    " AND status != ? AND claimed_by=?",
                    (
                        summary, json.dumps(artifacts or []), _now(), task_id, iteration,
                        EARLY_STOPPED_STATUS, agent_id,
                    ),
                )
                if cur.rowcount != 1:
                    raise StoreError(coded(
                        CHECK_REQUIRED,
                        "complete_task requires a passing run_checks on the current iteration.",
                    ))
        if frozen:
            raise StoreError(coded(
                EARLY_STOP, f"task {task_id} is frozen until a human reopens it."
            ))
        self.touch_agent(agent_id)
        return self.get_task(task_id)

    def task_graph(self, project_id: int) -> dict:
        tasks = self.list_tasks(project_id)
        return {
            "project_id": project_id,
            "tasks": [
                {
                    "id": t.id,
                    "title": t.title,
                    "status": t.status,
                    "depends_on": t.depends_on,
                    "claimed_by": t.claimed_by,
                    "ready": t.status == "open" and self._deps_done(t.id),
                }
                for t in tasks
            ],
        }

    # -------------------------------------------------------------- context

    def save_context(
        self, project_id: int, key: str, content: str, tags: Optional[list[str]] = None,
        author: str = "", task_id: Optional[int] = None,
    ) -> ContextEntry:
        tags = list(tags or [])
        self.get_project(project_id)
        task_iteration = 0
        if task_id is not None:
            task = self.get_task(task_id)
            if task.project_id != project_id:
                raise StoreError(
                    f"Task {task_id} belongs to project {task.project_id}, not {project_id}."
                )
            task_iteration = task.iteration
        digest = payload_key(CONTEXT_TYPE, content)
        try:
            return self._save_context_locked(
                project_id, key, content, tags, author, task_id, task_iteration, digest
            )
        except sqlite3.IntegrityError:
            row = self._conn.execute(
                "SELECT * FROM context WHERE project_id=? AND payload_hash=? ORDER BY id LIMIT 1",
                (project_id, digest),
            ).fetchone()
            if row is None:
                raise
            return self._context_from_row(row)

    def _save_context_locked(
        self,
        project_id: int,
        key: str,
        content: str,
        tags: list[str],
        author: str,
        task_id: Optional[int],
        task_iteration: int,
        digest: str,
    ) -> ContextEntry:
        with self._immediate():
            self._ensure_writable(project_id)
            if task_id is not None:
                status = self._conn.execute(
                    "SELECT status FROM tasks WHERE id=?", (task_id,)
                ).fetchone()
                if status is None:
                    raise StoreError(f"No task with id {task_id}.")
                if status["status"] == EARLY_STOPPED_STATUS:
                    raise StoreError(coded(
                        EARLY_STOP, f"task {task_id} is frozen until a human reopens it."
                    ))
            existing = self._conn.execute(
                "SELECT * FROM context WHERE project_id=? AND payload_hash=? ORDER BY id LIMIT 1",
                (project_id, digest),
            ).fetchone()
            if existing is not None:
                return self._context_from_row(existing)
            self._charge(project_id, author, count_tokens(content))
            current = self._conn.execute(
                "SELECT id FROM context WHERE project_id=? AND key=?",
                (project_id, key),
            ).fetchone()
            now = _now()
            if current is not None:
                if task_id is None:
                    self._conn.execute(
                        "UPDATE context SET content=?, tags=?, author=?, updated_at=?,"
                        " payload_hash=?, verified=0 WHERE id=?",
                        (content, json.dumps(tags), author, now, digest, current["id"]),
                    )
                else:
                    self._conn.execute(
                        "UPDATE context SET content=?, tags=?, author=?, updated_at=?,"
                        " payload_hash=?, verified=0, task_id=?, iteration=? WHERE id=?",
                        (
                            content, json.dumps(tags), author, now, digest,
                            task_id, task_iteration, current["id"],
                        ),
                    )
                entry_id = current["id"]
            else:
                cur = self._conn.execute(
                    "INSERT INTO context (project_id, key, content, tags, author, updated_at,"
                    " task_id, verified, iteration, payload_hash)"
                    " VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?, ?)",
                    (
                        project_id, key, content, json.dumps(tags), author, now,
                        task_id, task_iteration, digest,
                    ),
                )
                entry_id = cur.lastrowid
            if task_id is not None and FAILED_APPROACH_TAG in tags:
                self._conn.execute(
                    "UPDATE tasks SET approach_failures=approach_failures+1, updated_at=?"
                    " WHERE id=?",
                    (now, task_id),
                )
            row = self._conn.execute(
                "SELECT * FROM context WHERE id=?", (entry_id,)
            ).fetchone()
        return self._context_from_row(row)

    @staticmethod
    def _context_from_row(row: sqlite3.Row) -> ContextEntry:
        d = dict(row)
        d["tags"] = json.loads(d["tags"])
        d.pop("payload_hash", None)
        return ContextEntry(**d)

    @staticmethod
    def _decision_from_row(row: sqlite3.Row) -> Decision:
        d = dict(row)
        d.pop("payload_hash", None)
        return Decision(**d)

    def search_context(self, project_id: int, query: str = "", limit: int = 20) -> list[ContextEntry]:
        like = f"%{query}%"
        rows = self._conn.execute(
            "SELECT * FROM context WHERE project_id=? AND (key LIKE ? OR content LIKE ?"
            " OR tags LIKE ?) ORDER BY updated_at DESC LIMIT ?",
            (project_id, like, like, like, limit),
        ).fetchall()
        return [self._context_from_row(r) for r in rows]

    def search_context_for(
        self, project_id: int, query: str = "", limit: int = 20, agent_id: str = ""
    ) -> list[ContextEntry]:
        """Worker-facing search. Inspectors still see unverified and noise posts."""
        hits = self.search_context(project_id, query=query, limit=limit)
        if self.viewer_can_inspect(agent_id):
            return hits
        return [hit for hit in hits if hit.verified and NOISE_TAG not in hit.tags]

    def record_decision(
        self, project_id: int, decision: str, rationale: str = "", author: str = ""
    ) -> Decision:
        self.get_project(project_id)
        digest = payload_key(DECISION_TYPE, decision)
        try:
            with self._immediate():
                self._ensure_writable(project_id)
                existing = self._conn.execute(
                    "SELECT * FROM decisions WHERE project_id=? AND payload_hash=?"
                    " ORDER BY id LIMIT 1",
                    (project_id, digest),
                ).fetchone()
                if existing is not None:
                    return self._decision_from_row(existing)
                self._charge(project_id, author, count_tokens(decision))
                cur = self._conn.execute(
                    "INSERT INTO decisions (project_id, decision, rationale, author, created_at,"
                    " payload_hash) VALUES (?, ?, ?, ?, ?, ?)",
                    (project_id, decision, rationale, author, _now(), digest),
                )
                row = self._conn.execute(
                    "SELECT * FROM decisions WHERE id=?", (cur.lastrowid,)
                ).fetchone()
                return self._decision_from_row(row)
        except sqlite3.IntegrityError:
            row = self._conn.execute(
                "SELECT * FROM decisions WHERE project_id=? AND payload_hash=? ORDER BY id LIMIT 1",
                (project_id, digest),
            ).fetchone()
            if row is None:
                raise
            return self._decision_from_row(row)

    def list_decisions(self, project_id: int) -> list[Decision]:
        rows = self._conn.execute(
            "SELECT * FROM decisions WHERE project_id=? ORDER BY id", (project_id,)
        ).fetchall()
        return [self._decision_from_row(r) for r in rows]

    # --------------------------------------------------------------- review

    def submit_for_review(
        self, task_id: int, agent_id: str, content: str, self_assessment: str = ""
    ) -> Submission:
        self.get_task(task_id)
        frozen = False
        with self._immediate():
            row = self._conn.execute("SELECT * FROM tasks WHERE id=?", (task_id,)).fetchone()
            if row is None:
                raise StoreError(f"No task with id {task_id}.")
            if row["claimed_by"] and row["claimed_by"] != agent_id:
                raise StoreError(f"Task {task_id} is claimed by {row['claimed_by']}, not {agent_id}.")
            if row["status"] == EARLY_STOPPED_STATUS or row["approach_failures"] >= EARLY_STOP_K:
                if row["status"] != EARLY_STOPPED_STATUS:
                    self._freeze_task(task_id)
                frozen = True
            else:
                if row["status"] not in ("claimed", "in_progress"):
                    raise StoreError(
                        f"Task {task_id} is '{row['status']}'; only claimed/in_progress tasks"
                        " can be submitted for review."
                    )
                self._ensure_writable(row["project_id"])
                cur = self._conn.execute(
                    "INSERT INTO submissions (task_id, content, self_assessment, submitted_by,"
                    " created_at) VALUES (?, ?, ?, ?, ?)",
                    (task_id, content, self_assessment, agent_id, _now()),
                )
                from . import v4ops

                v4ops.note_retry_locked(self, row, int(cur.lastrowid), agent_id)
                updated = self._conn.execute(
                    "UPDATE tasks SET status='in_review', lease_expires_at=NULL, updated_at=?"
                    " WHERE id=? AND status != ?",
                    (_now(), task_id, EARLY_STOPPED_STATUS),
                )
                if updated.rowcount != 1:
                    raise StoreError(coded(
                        EARLY_STOP, f"task {task_id} is frozen until a human reopens it."
                    ))
                submission_id = cur.lastrowid
        if frozen:
            raise StoreError(coded(
                EARLY_STOP, f"task {task_id} is frozen until a human reopens it."
            ))
        self.touch_agent(agent_id)
        return self.get_submission(submission_id)

    def get_submission(self, submission_id: int) -> Submission:
        row = self._conn.execute(
            "SELECT * FROM submissions WHERE id=?", (submission_id,)
        ).fetchone()
        if row is None:
            raise StoreError(f"No submission with id {submission_id}.")
        return Submission(**dict(row))

    def review_queue(self, project_id: int) -> list[dict]:
        rows = self._conn.execute(
            "SELECT s.*, t.title, t.project_id, t.iteration FROM submissions s"
            " JOIN tasks t ON t.id = s.task_id"
            " WHERE s.status='pending' AND t.project_id=? ORDER BY s.id",
            (project_id,),
        ).fetchall()
        return [dict(r) for r in rows]

    def post_review(
        self,
        submission_id: int,
        reviewer: str,
        verdict: str,
        comments: str = "",
        require_check: bool = False,
    ) -> Review:
        sub = self.get_submission(submission_id)
        if sub.status != "pending":
            raise StoreError(f"Submission {submission_id} was already reviewed ({sub.status}).")
        if verdict not in ("approve", "request_changes"):
            raise StoreError("verdict must be 'approve' or 'request_changes'.")
        if reviewer == sub.submitted_by:
            raise StoreError("Self-review is not allowed: a different agent must review.")
        task = self.get_task(sub.task_id)
        self._ensure_writable(task.project_id)
        now = _now()
        frozen = False
        with self._immediate():
            current = self._conn.execute(
                "SELECT status FROM submissions WHERE id=?", (submission_id,)
            ).fetchone()
            if current is None or current["status"] != "pending":
                state = current["status"] if current else "missing"
                raise StoreError(f"Submission {submission_id} was already reviewed ({state}).")
            row = self._conn.execute(
                "SELECT * FROM tasks WHERE id=?", (sub.task_id,)
            ).fetchone()
            if row["status"] == EARLY_STOPPED_STATUS or row["approach_failures"] >= EARLY_STOP_K:
                if row["status"] != EARLY_STOPPED_STATUS:
                    self._freeze_task(sub.task_id)
                frozen = True
            elif verdict == "approve":
                iteration = int(row["iteration"])
                if require_check and not self.has_passing_check(sub.task_id, iteration):
                    raise StoreError(coded(
                        CHECK_REQUIRED,
                        "approve requires a passing run_checks on the current iteration.",
                    ))
                hook = getattr(self, "_before_terminal_write", None)
                if hook is not None:
                    hook()
                cur = self._conn.execute(
                    "INSERT INTO reviews (submission_id, task_id, verdict, comments, reviewer,"
                    " created_at) VALUES (?, ?, ?, ?, ?, ?)",
                    (submission_id, sub.task_id, verdict, comments, reviewer, now),
                )
                self._conn.execute(
                    "UPDATE submissions SET status='approved' WHERE id=? AND status='pending'",
                    (submission_id,),
                )
                updated = self._conn.execute(
                    "UPDATE tasks SET status='done', summary=?, updated_at=? WHERE id=?"
                    " AND iteration=? AND status != ?",
                    (sub.content[:500], now, sub.task_id, iteration, EARLY_STOPPED_STATUS),
                )
                if updated.rowcount != 1:
                    raise StoreError(coded(
                        CHECK_REQUIRED,
                        "approve requires a passing run_checks on the current iteration.",
                    ))
                review_id = cur.lastrowid
            else:
                lease = _lease_until(DEFAULT_LEASE_SECONDS)
                cur = self._conn.execute(
                    "INSERT INTO reviews (submission_id, task_id, verdict, comments, reviewer,"
                    " created_at) VALUES (?, ?, ?, ?, ?, ?)",
                    (submission_id, sub.task_id, verdict, comments, reviewer, now),
                )
                self._conn.execute(
                    "UPDATE submissions SET status='changes_requested' WHERE id=?",
                    (submission_id,),
                )
                updated = self._conn.execute(
                    "UPDATE tasks SET status='in_progress', iteration=iteration+1,"
                    " claimed_by=?, lease_expires_at=?, claimed_at=?, updated_at=? WHERE id=?"
                    " AND status != ?",
                    (sub.submitted_by, lease, now, now, sub.task_id, EARLY_STOPPED_STATUS),
                )
                if updated.rowcount != 1:
                    raise StoreError(coded(
                        EARLY_STOP, f"task {sub.task_id} is frozen until a human reopens it."
                    ))
                review_id = cur.lastrowid
            if not frozen:
                v3ops.append_ledger(
                    self,
                    int(row["project_id"]),
                    "review",
                    LEDGER_UNITS["review"],
                    reviewer,
                    str(review_id),
                )
                from . import v4ops

                v4ops.note_review_locked(
                    self,
                    row,
                    sub.submitted_by,
                    sub.content,
                    int(review_id),
                    reviewer,
                    verdict,
                )
        if frozen:
            raise StoreError(coded(
                EARLY_STOP, f"task {sub.task_id} is frozen until a human reopens it."
            ))
        self.touch_agent(reviewer)
        row = self._conn.execute("SELECT * FROM reviews WHERE id=?", (review_id,)).fetchone()
        return Review(**dict(row))

    def reviews_for_task(self, task_id: int) -> list[Review]:
        rows = self._conn.execute(
            "SELECT * FROM reviews WHERE task_id=? ORDER BY id", (task_id,)
        ).fetchall()
        return [Review(**dict(r)) for r in rows]

    # --------------------------------------------------------------- checks

    def record_check(
        self, task_id: int, command: str, exit_code: int, stdout: str, stderr: str,
        duration_seconds: float, latency_ms: int = 0,
    ) -> CheckRun:
        self.get_task(task_id)
        now = _now()
        with self._immediate():
            task_row = self._conn.execute(
                "SELECT iteration FROM tasks WHERE id=?", (task_id,)
            ).fetchone()
            if task_row is None:
                raise StoreError(f"No task with id {task_id}.")
            cur = self._conn.execute(
                "INSERT INTO checks (task_id, command, exit_code, stdout, stderr,"
                " duration_seconds, iteration, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    task_id, command, exit_code, stdout, stderr, duration_seconds,
                    task_row["iteration"], now,
                ),
            )
            task_row = self._conn.execute(
                "SELECT * FROM tasks WHERE id=?", (task_id,)
            ).fetchone()
            will_freeze = False
            if exit_code == 0:
                self._conn.execute(
                    "UPDATE tasks SET check_failures=0, updated_at=? WHERE id=?",
                    (now, task_id),
                )
                self._conn.execute(
                    "UPDATE context SET verified=1 WHERE task_id=? AND verified=0",
                    (task_id,),
                )
            else:
                self._conn.execute(
                    "UPDATE tasks SET check_failures=check_failures+1, updated_at=? WHERE id=?",
                    (now, task_id),
                )
                streak = self._conn.execute(
                    "SELECT check_failures, status FROM tasks WHERE id=?", (task_id,)
                ).fetchone()
                if (
                    streak["check_failures"] >= EARLY_STOP_K
                    and streak["status"] != EARLY_STOPPED_STATUS
                ):
                    will_freeze = True
                    self._freeze_task(task_id)
            from . import v4ops

            v4ops.note_check_locked(
                self,
                task_row,
                int(cur.lastrowid),
                exit_code,
                int(latency_ms),
                will_freeze,
            )
            row = self._conn.execute(
                "SELECT * FROM checks WHERE id=?", (cur.lastrowid,)
            ).fetchone()
        check_data = dict(row)
        check_data.pop("iteration", None)
        return CheckRun(**check_data)

    # --------------------------------------------------------------- agents

    def register_agent(
        self,
        agent_id: str,
        role: str = "any",
        capabilities: str = "",
        token_cap: Optional[int] = None,
        call_cap: Optional[int] = None,
    ) -> Agent:
        with self._immediate():
            self._conn.execute(
                "INSERT INTO agents (id, role, capabilities, last_seen, token_cap, call_cap)"
                " VALUES (?, ?, ?, ?, ?, ?)"
                " ON CONFLICT (id) DO UPDATE SET role=excluded.role,"
                " capabilities=excluded.capabilities, last_seen=excluded.last_seen,"
                " token_cap=CASE"
                " WHEN agents.token_cap IS NULL THEN excluded.token_cap"
                " WHEN excluded.token_cap IS NULL THEN agents.token_cap"
                " WHEN excluded.token_cap < agents.token_cap THEN excluded.token_cap"
                " ELSE agents.token_cap END,"
                " call_cap=CASE"
                " WHEN agents.call_cap IS NULL THEN excluded.call_cap"
                " WHEN excluded.call_cap IS NULL THEN agents.call_cap"
                " WHEN excluded.call_cap < agents.call_cap THEN excluded.call_cap"
                " ELSE agents.call_cap END",
                (agent_id, role, capabilities, _now(), token_cap, call_cap),
            )
        row = self._conn.execute("SELECT * FROM agents WHERE id=?", (agent_id,)).fetchone()
        return Agent(**dict(row))

    def touch_agent(self, agent_id: str) -> None:
        """Refresh last_seen for an agent that already registered.

        Claiming or posting must not insert an unknown agent with NULL caps.
        That row would skip personal limits and spend a capped mission budget.
        """
        ident = agent_id.strip() if isinstance(agent_id, str) else ""
        if not ident:
            return
        with self._immediate():
            self._conn.execute(
                "UPDATE agents SET last_seen=? WHERE id=?",
                (_now(), ident),
            )

    def list_agents(self) -> list[Agent]:
        rows = self._conn.execute("SELECT * FROM agents ORDER BY id").fetchall()
        return [Agent(**dict(r)) for r in rows]

    # ---------------------------------------------------------- discussions

    def open_discussion(self, project_id: int, topic: str, agent_id: str = "") -> Discussion:
        self.get_project(project_id)
        self._ensure_writable(project_id)
        with self._immediate():
            cur = self._conn.execute(
                "INSERT INTO discussions (project_id, topic, opened_by, created_at)"
                " VALUES (?, ?, ?, ?)",
                (project_id, topic, agent_id, _now()),
            )
        if agent_id:
            self.touch_agent(agent_id)
        return self.get_discussion(cur.lastrowid)

    def get_discussion(self, discussion_id: int) -> Discussion:
        row = self._conn.execute(
            "SELECT * FROM discussions WHERE id=?", (discussion_id,)
        ).fetchone()
        if row is None:
            raise StoreError(f"No discussion with id {discussion_id}.")
        return Discussion(**dict(row))

    def list_discussions(self, project_id: int, status: Optional[str] = None) -> list[Discussion]:
        q = "SELECT * FROM discussions WHERE project_id=?"
        args: list[Any] = [project_id]
        if status:
            q += " AND status=?"
            args.append(status)
        return [Discussion(**dict(r)) for r in self._conn.execute(q + " ORDER BY id", args)]

    def discussion_posts(self, discussion_id: int) -> list[DiscussionPost]:
        rows = self._conn.execute(
            "SELECT * FROM discussion_posts WHERE discussion_id=? ORDER BY id",
            (discussion_id,),
        ).fetchall()
        return [DiscussionPost(**dict(r)) for r in rows]

    def post_to_discussion(
        self, discussion_id: int, agent_id: str, position: str
    ) -> DiscussionPost:
        disc = self.get_discussion(discussion_id)
        if disc.status != "open":
            raise StoreError(
                f"Discussion {discussion_id} is resolved: {disc.resolution!r}."
                " Open a new discussion to revisit it."
            )
        self._ensure_writable(disc.project_id)
        with self._immediate():
            cur = self._conn.execute(
                "INSERT INTO discussion_posts (discussion_id, agent_id, position, created_at)"
                " VALUES (?, ?, ?, ?)",
                (discussion_id, agent_id, position, _now()),
            )
        self.touch_agent(agent_id)
        row = self._conn.execute(
            "SELECT * FROM discussion_posts WHERE id=?", (cur.lastrowid,)
        ).fetchone()
        return DiscussionPost(**dict(row))

    def resolve_discussion(
        self, discussion_id: int, agent_id: str, resolution: str, rationale: str = ""
    ) -> dict:
        disc = self.get_discussion(discussion_id)
        if disc.status != "open":
            raise StoreError(f"Discussion {discussion_id} is already resolved.")
        posts = self.discussion_posts(discussion_id)
        voices = {p.agent_id for p in posts}
        # consensus needs an actual exchange, not a monologue
        if len(voices) < 2:
            raise StoreError(
                f"Discussion {discussion_id} has positions from {len(voices)} agent(s);"
                " at least 2 distinct agents must post before it can be resolved."
            )
        self._ensure_writable(disc.project_id)
        digest = "; ".join(f"{p.agent_id}: {p.position[:120]}" for p in posts[-6:])
        decision = self.record_decision(
            disc.project_id,
            decision=resolution,
            rationale=(rationale + " " if rationale else "")
            + f"[Consensus from discussion #{discussion_id} '{disc.topic}' — {digest}]",
            author=agent_id,
        )
        with self._immediate():
            self._conn.execute(
                "UPDATE discussions SET status='resolved', resolution=?, resolved_at=?"
                " WHERE id=?",
                (resolution, _now(), discussion_id),
            )
        return {
            "discussion": self.get_discussion(discussion_id).model_dump(),
            "recorded_decision": decision.model_dump(),
        }

    # ---------------------------------------------------------------- retro

    def get_retrospective(self, project_id: int) -> dict:
        project = self.get_project(project_id)
        tasks = self.list_tasks(project_id)
        reviews = self._conn.execute(
            "SELECT r.* FROM reviews r JOIN tasks t ON t.id = r.task_id WHERE t.project_id=?",
            (project_id,),
        ).fetchall()
        checks = self._conn.execute(
            "SELECT c.* FROM checks c JOIN tasks t ON t.id = c.task_id WHERE t.project_id=?",
            (project_id,),
        ).fetchall()
        subs = self._conn.execute(
            "SELECT s.* FROM submissions s JOIN tasks t ON t.id = s.task_id"
            " WHERE t.project_id=?",
            (project_id,),
        ).fetchall()

        bounces = sum(1 for r in reviews if r["verdict"] == "request_changes")
        checks_passed = sum(1 for c in checks if c["exit_code"] == 0)

        agents: dict[str, dict] = {}

        def agent(aid: str) -> dict:
            return agents.setdefault(
                aid,
                {"agent_id": aid, "tasks_completed": 0, "submissions": 0,
                 "changes_requested_received": 0, "reviews_given": 0},
            )

        for t in tasks:
            if t.status == "done" and t.claimed_by:
                agent(t.claimed_by)["tasks_completed"] += 1
        for s in subs:
            agent(s["submitted_by"])["submissions"] += 1
            if s["status"] == "changes_requested":
                agent(s["submitted_by"])["changes_requested_received"] += 1
        for r in reviews:
            agent(r["reviewer"])["reviews_given"] += 1

        hotspots = sorted(
            ({"id": t.id, "title": t.title, "iterations": t.iteration}
             for t in tasks if t.iteration > 0),
            key=lambda x: -x["iterations"],
        )
        return {
            "project": project.model_dump(),
            "totals": {
                "tasks": len(tasks),
                "done": sum(1 for t in tasks if t.status == "done"),
                "total_iterations": sum(t.iteration for t in tasks),
                "reviews": len(reviews),
                "review_bounce_rate": round(bounces / len(reviews), 2) if reviews else None,
                "check_runs": len(checks),
                "check_pass_rate": round(checks_passed / len(checks), 2) if checks else None,
                "decisions_recorded": len(self.list_decisions(project_id)),
            },
            "agents": sorted(agents.values(), key=lambda a: a["agent_id"]),
            "hotspots": hotspots,
        }

    # ------------------------------------------------------------- briefing

    def get_briefing(self, task_id: int) -> Briefing:
        task = self.get_task(task_id)
        project = self.get_project(task.project_id)
        dep_summaries = [
            {"id": d.id, "title": d.title, "summary": d.summary}
            for d in (self.get_task(dep) for dep in task.depends_on)
            if d.status == "done"
        ]
        related = self.search_context(task.project_id, f"task-{task_id}", limit=10)
        # also surface the most recent general context entries
        seen = {c.id for c in related}
        for entry in self.search_context(task.project_id, "", limit=5):
            if entry.id not in seen:
                related.append(entry)
        return Briefing(
            project=project,
            task=task,
            dependency_summaries=dep_summaries,
            decisions=self.list_decisions(task.project_id),
            related_context=related,
            prior_review_feedback=self.reviews_for_task(task_id),
        )

    # ------------------------------------------------------- frontier brief

    def frontier_brief(self, project_id: int) -> str:
        """Worker-facing brief: verified decisions, recent failures, then context."""
        project = self.get_project(project_id)
        decisions = [
            line for line in (one_line(item.decision) for item in self.list_decisions(project_id))
            if line.strip()
        ]
        rows = self._conn.execute(
            "SELECT * FROM context WHERE project_id=? AND verified=1 ORDER BY id",
            (project_id,),
        ).fetchall()
        entries = [self._context_from_row(row) for row in rows]

        def lines_for(keep) -> list[str]:
            found: list[str] = []
            for entry in entries:
                if not keep(entry):
                    continue
                line = one_line(entry.content)
                if line.strip():
                    found.append(line)
            return found

        failed = lines_for(
            lambda entry: FAILED_APPROACH_TAG in entry.tags and NOISE_TAG not in entry.tags
        )[-RECENT_FAILED_APPROACHES:]
        high_signal = lines_for(
            lambda entry: HIGH_SIGNAL_TAG in entry.tags
            and FAILED_APPROACH_TAG not in entry.tags
            and NOISE_TAG not in entry.tags
        )
        context = lines_for(
            lambda entry: HIGH_SIGNAL_TAG not in entry.tags
            and FAILED_APPROACH_TAG not in entry.tags
            and NOISE_TAG not in entry.tags
        )
        return render_frontier_brief(
            project_id=project.id,
            goal=project.goal,
            constraints=project.constraints,
            steering=project.steering,
            decisions=decisions,
            failed=failed,
            high_signal=high_signal,
            context=context,
        )

    # -------------------------------------------------------------- steering

    def set_paused(self, project_id: int, paused: bool) -> None:
        self.get_project(project_id)
        with self._immediate():
            self._conn.execute(
                "UPDATE projects SET paused=? WHERE id=?",
                (1 if paused else 0, project_id),
            )

    def set_steering(self, project_id: int, instruction: str) -> None:
        self.get_project(project_id)
        cleaned = instruction.replace("\r", " ").replace("\n", " ")
        with self._immediate():
            self._conn.execute(
                "UPDATE projects SET steering=? WHERE id=?",
                (cleaned, project_id),
            )

    def set_entry_tag(self, project_id: int, entry_id: int, tag: str) -> None:
        self.get_project(project_id)
        row = self._conn.execute("SELECT * FROM context WHERE id=?", (entry_id,)).fetchone()
        if row is None or row["project_id"] != project_id:
            raise StoreError(f"No context entry {entry_id} on project {project_id}.")
        tags = [item for item in json.loads(row["tags"]) if item not in (NOISE_TAG, HIGH_SIGNAL_TAG)]
        tags.append(tag)
        with self._immediate():
            self._conn.execute(
                "UPDATE context SET tags=?, updated_at=? WHERE id=?",
                (json.dumps(tags), _now(), entry_id),
            )

    def override_decision(
        self, project_id: int, decision_id: int, decision: str, rationale: str
    ) -> Decision:
        self.get_project(project_id)
        row = self._conn.execute(
            "SELECT * FROM decisions WHERE id=?", (decision_id,)
        ).fetchone()
        if row is None or row["project_id"] != project_id:
            raise StoreError(f"No decision {decision_id} on project {project_id}.")
        digest = payload_key(DECISION_TYPE, decision)
        with self._immediate():
            self._conn.execute(
                "UPDATE decisions SET decision=?, rationale=?, payload_hash=? WHERE id=?",
                (decision, rationale, digest, decision_id),
            )
            updated = self._conn.execute(
                "SELECT * FROM decisions WHERE id=?", (decision_id,)
            ).fetchone()
        return self._decision_from_row(updated)

    def reopen_slice(self, project_id: int, task_id: int) -> Task:
        task = self.get_task(task_id)
        if task.project_id != project_id:
            raise StoreError(
                f"Task {task_id} belongs to project {task.project_id}, not {project_id}."
            )
        with self._immediate():
            row = self._conn.execute(
                "SELECT status FROM tasks WHERE id=?", (task_id,)
            ).fetchone()
            if row is None or row["status"] != EARLY_STOPPED_STATUS:
                status = row["status"] if row else "missing"
                raise StoreError(
                    f"Task {task_id} is '{status}'; only early_stopped slices can be reopened."
                )
            self._conn.execute(
                "UPDATE tasks SET status='open', claimed_by=NULL, lease_expires_at=NULL,"
                " check_failures=0, approach_failures=0, updated_at=? WHERE id=? AND status=?",
                (_now(), task_id, EARLY_STOPPED_STATUS),
            )
            # early_stopped -> open does not trip tasks_v05_lease_epoch (claimed_by
            # stays NULL and the new status is not a live claim). Bump the epoch here.
            self._conn.execute(
                "UPDATE tasks SET lease_iteration = lease_iteration + 1, lease_jti = NULL"
                " WHERE id=?",
                (task_id,),
            )
        return self.get_task(task_id)

    # ------------------------------------------------------------------ v0.3

    def register_donor(self, agent_id: str, capabilities: Optional[list[str]] = None, **caps):
        return v3ops.register_donor(self, agent_id, capabilities=capabilities, **caps)

    def get_donor(self, agent_id: str) -> dict:
        return v3ops.get_donor(self, agent_id)

    def artifact_put(self, project_id: int, name: str, payload: bytes, agent_id: str) -> dict:
        return v3ops.artifact_put(self, project_id, name, payload, agent_id)

    def artifact_promote(self, project_id: int, ref: str, artifact_id: int, agent_id: str, **kw):
        return v3ops.artifact_promote(self, project_id, ref, artifact_id, agent_id, **kw)

    def artifact_refs(self, project_id: int) -> list[dict]:
        return v3ops.artifact_refs(self, project_id)

    def create_proposal(self, project_id: int, agent_id: str, kind: str, payload: dict) -> dict:
        return v3ops.create_proposal(self, project_id, agent_id, kind, payload)

    def cast_vote(self, proposal_id: int, agent_id: str, secret: str, choice: str) -> dict:
        v3ops.assert_donor_secret(self, agent_id, secret)
        return v3ops.cast_vote(self, proposal_id, agent_id, choice)

    def get_ledger(self, project_id: int) -> dict:
        return v3ops.get_ledger(self, project_id)

    def verify_ledger(self, project_id: int) -> dict:
        return v3ops.verify_ledger(self, project_id)
