"""ForgeSwarm v0.4 routing: probes, integer scores, tiers, and dispatch.

Mirrors the frozen acceptance rules. This module does not import the
acceptance package. Every quotient is floor division of non-negative ints.
"""

from __future__ import annotations

import hashlib
import heapq
from datetime import datetime, timedelta

M64 = (1 << 64) - 1
ROLES = ("planner", "implementer", "reviewer")
PROBE_SUITE = "fs-probe-v0.4"
PROBE_ITEMS = 3
PROBE_PASS = 600
PROBE_TIMEOUT_SECONDS = 300
PROBE_RETRY_COOLDOWN_SECONDS = 600
PROBE_MAX_ATTEMPTS = 3
PROBE_ANSWER_MAX_BYTES = 2048
PROBE_ANSWER_ITEM_MAX_BYTES = 512
PROBE_PROMPT_MAX_TOKENS = 400

SCORE_MAX = 1000
WINDOW = 50
K_PRIOR = 8
PRIOR_SCORE = 300
PEN_CAP = 400
Q_PCT = 80
EFF_PCT = 20
EFF_NEUTRAL = 500
TOK_BASE = {"review": 12000, "probe": 2000}
LAT_BASE_MS = {
    "check": 120000,
    "review_author": 900000,
    "review_reviewer": 300000,
    "probe": 30000,
}
REVIEW_PAIR_W = (3, 2, 1)
REVIEWER_EVENT_WEIGHT = 2
CHECK_WEIGHT = 2
CHECK_FAIL_CAP_PER_TASK_ITER = 3
CHECK_PASS_CAP_PER_TASK_ITER = 1
PROBE_WEIGHT = 4
ABANDON_PENALTY = 50
RETRY_PENALTY = 20
EARLY_STOP_PENALTY = 100

PROMOTE = {"tier0": 700, "tier1": 850}
DEMOTE = {"tier1": 450, "tier2": 700}
MIN_N_PROMOTE = {"tier0": 6, "tier1": 20}
MIN_N_DEMOTE = 6
EMERGENCY_DEMOTE_SCORE = 250
COOLDOWN_SECONDS = 3600
MIN_DISTINCT_REVIEWERS_TIER2 = 3
AUTO_TIER2 = 1
PIN_TTL_SECONDS_DEFAULT = 86400
PROBATION_MAX_ACTIVE = 1
DEFAULT_LEASE_SECONDS = 900
# Idle pull claims are observed as abandons once the board is read. 30s matches
# the acceptance step of advance(31) without changing claim_task's 900s lease.
DISPATCH_DEFAULT_LEASE_SECONDS = 30
GENESIS_HASH = "0" * 64
LEDGER_TASK_UNITS = 10

ROLE_INVALID = "ROLE_INVALID"
PROBE_NOT_FOUND = "PROBE_NOT_FOUND"
PROBE_ACTIVE = "PROBE_ACTIVE"
PROBE_COOLDOWN = "PROBE_COOLDOWN"
PROBE_LIMIT = "PROBE_LIMIT"
PROBE_EXPIRED = "PROBE_EXPIRED"
PROBE_CLOSED = "PROBE_CLOSED"
PROBE_ANSWER_INVALID = "PROBE_ANSWER_INVALID"
CALIBRATION_REQUIRED = "CALIBRATION_REQUIRED"
PROBATION_LIMIT = "PROBATION_LIMIT"
NO_ELIGIBLE_TASK = "NO_ELIGIBLE_TASK"
PIN_NOT_FOUND = "PIN_NOT_FOUND"

NAMES = ["alpha", "bravo", "charlie", "delta", "echo", "foxtrot"]

V4_SCHEMA = """
CREATE TABLE IF NOT EXISTS role_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    agent_id TEXT NOT NULL,
    role TEXT NOT NULL,
    project_id INTEGER,
    kind TEXT NOT NULL,
    source_kind TEXT NOT NULL,
    source_id INTEGER NOT NULL,
    sample INTEGER NOT NULL,
    weight INTEGER NOT NULL,
    penalty INTEGER NOT NULL,
    tokens INTEGER NOT NULL,
    latency_ms INTEGER NOT NULL,
    counterparty TEXT NOT NULL DEFAULT '',
    prev_hash TEXT NOT NULL,
    entry_hash TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS donor_scores (
    agent_id TEXT NOT NULL,
    role TEXT NOT NULL,
    n INTEGER NOT NULL,
    q INTEGER NOT NULL,
    eff INTEGER NOT NULL,
    penalty INTEGER NOT NULL,
    score INTEGER NOT NULL,
    PRIMARY KEY (agent_id, role)
);
CREATE TABLE IF NOT EXISTS probes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    agent_id TEXT NOT NULL,
    role TEXT NOT NULL,
    project_id INTEGER,
    attempt INTEGER NOT NULL,
    status TEXT NOT NULL,
    score INTEGER,
    item_scores TEXT,
    items_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    deadline_at TEXT NOT NULL,
    closed_at TEXT
);
CREATE TABLE IF NOT EXISTS tier_pins (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    agent_id TEXT NOT NULL,
    tier TEXT NOT NULL,
    source TEXT NOT NULL,
    source_ref TEXT,
    expires_at TEXT,
    released_at TEXT,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS tier_state (
    agent_id TEXT PRIMARY KEY,
    cooldown_until TEXT
);
CREATE TABLE IF NOT EXISTS tier_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    agent_id TEXT NOT NULL,
    from_tier TEXT NOT NULL,
    to_tier TEXT NOT NULL,
    source TEXT NOT NULL,
    reason TEXT NOT NULL,
    snapshot TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS dispatch_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id INTEGER NOT NULL,
    task_id INTEGER NOT NULL,
    agent_id TEXT NOT NULL,
    role TEXT NOT NULL,
    affinity INTEGER NOT NULL,
    candidates INTEGER NOT NULL,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_role_events_agent ON role_events(agent_id, role, id);
CREATE INDEX IF NOT EXISTS idx_probes_agent ON probes(agent_id, role, id);
CREATE INDEX IF NOT EXISTS idx_tier_pins_agent ON tier_pins(agent_id, id);
"""

IMMUTABLE_V4 = ("role_events", "tier_history", "dispatch_log")

SCORE_EVENT_FIELDS = (
    "seq",
    "agent_id",
    "role",
    "project_id",
    "kind",
    "source_kind",
    "source_id",
    "sample",
    "weight",
    "penalty",
    "tokens",
    "latency_ms",
    "counterparty",
    "prev_hash",
    "created_at",
)


def install_v4_triggers(conn) -> None:
    for table in IMMUTABLE_V4:
        conn.execute(
            f"CREATE TRIGGER IF NOT EXISTS {table}_no_update BEFORE UPDATE ON {table} "
            "BEGIN SELECT RAISE(ABORT, 'immutable'); END"
        )
        conn.execute(
            f"CREATE TRIGGER IF NOT EXISTS {table}_no_delete BEFORE DELETE ON {table} "
            "BEGIN SELECT RAISE(ABORT, 'immutable'); END"
        )


def add_seconds(stamp: str, seconds: int) -> str:
    base = datetime.fromisoformat(stamp)
    return (base + timedelta(seconds=int(seconds))).isoformat(timespec="seconds")


def elapsed_ms(start: str, end: str) -> int:
    """Whole milliseconds between two domain timestamps. Never negative."""
    delta = datetime.fromisoformat(end) - datetime.fromisoformat(start)
    total = delta.days * 86400 + delta.seconds
    if total < 0:
        return 0
    return total * 1000 + delta.microseconds // 1000


def stamp_before(left: str, right: str) -> bool:
    return left < right


def seed64(agent_id: str, role: str, attempt: int) -> int:
    digest = hashlib.sha256(
        f"{PROBE_SUITE}|{agent_id}|{role}|{attempt}".encode()
    ).hexdigest()
    return int(digest[:16], 16)


class Rng:
    """SplitMix64. All operations stay inside uint64."""

    def __init__(self, seed: int) -> None:
        self.s = seed & M64

    def next(self) -> int:
        self.s = (self.s + 0x9E3779B97F4A7C15) & M64
        z = self.s
        z = ((z ^ (z >> 30)) * 0xBF58476D1CE4E5B9) & M64
        z = ((z ^ (z >> 27)) * 0x94D049BB133111EB) & M64
        return z ^ (z >> 31)

    def rand(self, lo: int, hi: int) -> int:
        return lo + self.next() % (hi - lo + 1)


def gen_items(agent_id: str, role: str, attempt: int) -> list[dict]:
    rng = Rng(seed64(agent_id, role, attempt))
    items: list[dict] = []
    for _ in range(PROBE_ITEMS):
        if role == "implementer":
            a0 = rng.rand(1, 99)
            mult = rng.rand(3, 17)
            add = rng.rand(1, 99)
            mod = rng.rand(101, 997)
            steps = rng.rand(5, 12)
            value = a0
            for _i in range(steps):
                value = (value * mult + add) % mod
            items.append(
                {
                    "prompt": (
                        f"a={a0}; repeat {steps} times: "
                        f"a=(a*{mult}+{add})%{mod}. Output final a."
                    ),
                    "expected": str(value),
                }
            )
        elif role == "reviewer":
            rows: list[list[int]] = []
            wrong: list[int] = []
            for index in range(1, 9):
                left = rng.rand(2, 99)
                right = rng.rand(2, 99)
                op = rng.rand(0, 2)
                result = (left + right, left * right, left - right)[op]
                if rng.rand(0, 3) == 0:
                    result += rng.rand(1, 9)
                    wrong.append(index)
                rows.append([left, right, op, result])
            if not wrong:
                rows[0][3] += rng.rand(1, 9)
                wrong.append(1)
            lines = [
                f"{index}: {left}{'+*-'[op]}{right}={result}"
                for index, (left, right, op, result) in enumerate(rows, 1)
            ]
            items.append(
                {
                    "prompt": "List wrong claims as sorted comma-separated indexes:\n"
                    + "\n".join(lines),
                    "expected": ",".join(map(str, wrong)),
                    "_lines": lines,
                }
            )
        else:
            order = list(NAMES)
            for index in range(5, 0, -1):
                swap = rng.rand(0, index)
                order[index], order[swap] = order[swap], order[index]
            edges: list[tuple[str, str]] = []
            for dest in range(1, 6):
                for src in range(dest):
                    if rng.rand(0, 3) == 0:
                        edges.append((order[src], order[dest]))
            indeg = {name: 0 for name in order}
            adjacent: dict[str, list[str]] = {name: [] for name in order}
            for src, dest in edges:
                indeg[dest] += 1
                adjacent[src].append(dest)
            heap = [name for name in order if indeg[name] == 0]
            heapq.heapify(heap)
            out: list[str] = []
            while heap:
                node = heapq.heappop(heap)
                out.append(node)
                for dest in adjacent[node]:
                    indeg[dest] -= 1
                    if indeg[dest] == 0:
                        heapq.heappush(heap, dest)
            items.append(
                {
                    "prompt": (
                        "Smallest lexicographic topological order, comma-separated. "
                        "Edges (a->b): "
                        + "; ".join(f"{src}->{dest}" for src, dest in edges)
                        + ". Nodes: "
                        + ",".join(sorted(order))
                    ),
                    "expected": ",".join(out),
                    "_edges": edges,
                    "_nodes": order,
                }
            )
    return items


def grade_item(role: str, item: dict, answer: str) -> int:
    text = answer.strip()
    if role == "implementer":
        return 1000 if text == item["expected"] else 0
    if role == "reviewer":
        expected = set(filter(None, item["expected"].split(",")))
        got = set(filter(None, text.replace(" ", "").split(",")))
        union = len(expected | got)
        return 1000 * len(expected & got) // union if union else 1000
    if text == item["expected"]:
        return 1000
    got = [part.strip() for part in text.split(",")]
    if sorted(got) == sorted(item["_nodes"]):
        pos = {name: index for index, name in enumerate(got)}
        if all(pos[src] < pos[dest] for src, dest in item["_edges"]):
            return 500
    return 0


def grade(role: str, items: list[dict], answers: list[str]) -> int:
    return sum(grade_item(role, item, answer) for item, answer in zip(items, answers)) // 3


def item_scores(role: str, items: list[dict], answers: list[str]) -> list[int]:
    return [grade_item(role, item, answer) for item, answer in zip(items, answers)]


def answers_valid(answers: object) -> bool:
    if not isinstance(answers, list) or len(answers) != PROBE_ITEMS:
        return False
    total = 0
    for item in answers:
        if isinstance(item, bool) or not isinstance(item, str):
            return False
        size = len(item.encode("utf-8"))
        if size > PROBE_ANSWER_ITEM_MAX_BYTES:
            return False
        total += size
    return total <= PROBE_ANSWER_MAX_BYTES


def efficiency_bases(kind: str) -> tuple[int | None, int | None]:
    if kind in ("check_pass", "check_fail"):
        return None, LAT_BASE_MS["check"]
    if kind in ("review_approved", "review_changes"):
        return TOK_BASE["review"], LAT_BASE_MS["review_author"]
    if kind in ("review_agree", "review_disagree", "review_reversed"):
        return None, LAT_BASE_MS["review_reviewer"]
    if kind == "probe":
        return TOK_BASE["probe"], LAT_BASE_MS["probe"]
    return None, None


def score_events(rows: list) -> list[dict]:
    """Attach efficiency baselines. ``rows`` are sqlite rows or dicts."""
    mapped = []
    for row in rows:
        kind = row["kind"]
        tok_base, lat_base = efficiency_bases(kind)
        mapped.append(
            {
                "kind": kind,
                "sample": int(row["sample"]),
                "weight": int(row["weight"]),
                "penalty": int(row["penalty"]),
                "tokens": int(row["tokens"]),
                "latency_ms": int(row["latency_ms"]),
                "tok_base": tok_base,
                "lat_base": lat_base,
            }
        )
    return mapped


def score_role(events: list[dict]) -> dict:
    """Score the last WINDOW events. Penalty rows stay inside the window."""
    window = events[-WINDOW:]
    scored = [event for event in window if event["weight"] > 0]
    count = len(scored)
    weight = sum(event["weight"] for event in scored)
    quality = (
        sum(event["weight"] * event["sample"] for event in scored) // weight
        if weight
        else PRIOR_SCORE
    )
    token_eff = [
        min(SCORE_MAX, SCORE_MAX * event["tok_base"] // max(event["tokens"], 1))
        for event in scored
        if event["tokens"] > 0 and event.get("tok_base")
    ]
    lat_eff = [
        min(SCORE_MAX, SCORE_MAX * event["lat_base"] // max(event["latency_ms"], 1))
        for event in scored
        if event["latency_ms"] > 0 and event.get("lat_base")
    ]
    token_mean = sum(token_eff) // len(token_eff) if token_eff else None
    lat_mean = sum(lat_eff) // len(lat_eff) if lat_eff else None
    if token_mean is None and lat_mean is None:
        efficiency = EFF_NEUTRAL
    elif lat_mean is None:
        efficiency = token_mean
    elif token_mean is None:
        efficiency = lat_mean
    else:
        efficiency = (token_mean + lat_mean) // 2
    raw = (quality * Q_PCT + efficiency * EFF_PCT) // 100 if weight else PRIOR_SCORE
    shrunk = (raw * count + PRIOR_SCORE * K_PRIOR) // (count + K_PRIOR)
    penalty = min(PEN_CAP, sum(event["penalty"] for event in window))
    return {
        "n": count,
        "q": quality,
        "eff": efficiency,
        "raw": raw,
        "shrunk": shrunk,
        "penalty": penalty,
        "score": max(0, shrunk - penalty),
    }


def public_score(row: dict) -> dict:
    return {
        "n": int(row["n"]),
        "q": int(row["q"]),
        "eff": int(row["eff"]),
        "penalty": int(row["penalty"]),
        "score": int(row["score"]),
    }


def empty_score() -> dict:
    return public_score(score_role([]))


def tier_score(role_scores: dict[str, dict]) -> tuple[int, int]:
    total = sum(row["n"] for row in role_scores.values())
    if total == 0:
        return 0, 0
    return sum(row["score"] * row["n"] for row in role_scores.values()) // total, total


def decide(
    tier: str,
    ts: int,
    count: int,
    calibrated: bool,
    distinct_reviewers: int,
    in_cooldown: bool,
    pinned: bool,
    auto_tier2: bool = True,
) -> tuple[str, str]:
    """Return ``(new_tier, reason)``. Reason ``hold`` means no change."""
    if pinned:
        return tier, "pinned"
    if count >= MIN_N_DEMOTE and tier in DEMOTE and ts < DEMOTE[tier]:
        nxt = {"tier1": "tier0", "tier2": "tier1"}[tier]
        if in_cooldown and ts >= EMERGENCY_DEMOTE_SCORE:
            return tier, "cooldown"
        if ts < EMERGENCY_DEMOTE_SCORE:
            return nxt, "emergency_demote"
        return nxt, "demote"
    if tier == "tier0" and calibrated and count >= MIN_N_PROMOTE["tier0"] and ts >= PROMOTE["tier0"]:
        return ("tier1", "promote") if not in_cooldown else (tier, "cooldown")
    if (
        tier == "tier1"
        and auto_tier2
        and count >= MIN_N_PROMOTE["tier1"]
        and ts >= PROMOTE["tier1"]
        and distinct_reviewers >= MIN_DISTINCT_REVIEWERS_TIER2
    ):
        return ("tier2", "promote") if not in_cooldown else (tier, "cooldown")
    return tier, "hold"


def pair_weight(prior_same_direction: int, reciprocal: bool) -> int:
    """Author-side weight. Reciprocal reviews floor-divide by two."""
    if prior_same_direction < 0:
        prior_same_direction = 0
    if prior_same_direction >= len(REVIEW_PAIR_W):
        base = 0
    else:
        base = REVIEW_PAIR_W[prior_same_direction]
    if reciprocal:
        return base // 2
    return base


def eval_view(tier: str, reason: str, new_tier: str) -> dict:
    if new_tier == tier:
        return {"decision": "hold", "reason": reason}
    return {"decision": reason, "reason": reason}
