"""Independent oracle for ForgeSwarm v0.4 probes, scores, and tier decisions.

Mirrors ``ref_v04.py`` (the frozen reference) for §4.3, §5.3, and §6.1.
The server must not import this module. Integer arithmetic only.
Demotion below ``EMERGENCY`` is reported as ``emergency_demote`` (§6.2).
"""

from __future__ import annotations

import hashlib
import heapq

M64 = (1 << 64) - 1
SUITE = "fs-probe-v0.4"
ROLES = ("planner", "implementer", "reviewer")
WINDOW, K_PRIOR, PRIOR_SCORE, PEN_CAP = 50, 8, 300, 400
TOK_BASE = {"review": 12000, "probe": 2000}
LAT_BASE_MS = {
    "check": 120000,
    "review_author": 900000,
    "review_reviewer": 300000,
    "probe": 30000,
}
EFF_NEUTRAL = 500

PROMOTE = {"tier0": 700, "tier1": 850}
DEMOTE = {"tier1": 450, "tier2": 700}
MIN_N = {"tier0": 6, "tier1": 20}
MIN_N_DEMOTE = 6
EMERGENCY = 250
COOLDOWN = 3600
NAMES = ["alpha", "bravo", "charlie", "delta", "echo", "foxtrot"]


def seed64(agent_id: str, role: str, attempt: int) -> int:
    digest = hashlib.sha256(f"{SUITE}|{agent_id}|{role}|{attempt}".encode()).hexdigest()
    return int(digest[:16], 16)


class Rng:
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
    for _ in range(3):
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
        min(1000, 1000 * event["tok_base"] // max(event["tokens"], 1))
        for event in scored
        if event["tokens"] > 0 and event.get("tok_base")
    ]
    lat_eff = [
        min(1000, 1000 * event["lat_base"] // max(event["latency_ms"], 1))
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
    raw = (quality * 80 + efficiency * 20) // 100 if weight else PRIOR_SCORE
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
        if in_cooldown and ts >= EMERGENCY:
            return tier, "cooldown"
        if ts < EMERGENCY:
            return nxt, "emergency_demote"
        return nxt, "demote"
    if tier == "tier0" and calibrated and count >= 6 and ts >= 700:
        return ("tier1", "promote") if not in_cooldown else (tier, "cooldown")
    if (
        tier == "tier1"
        and auto_tier2
        and count >= 20
        and ts >= 850
        and distinct_reviewers >= 3
    ):
        return ("tier2", "promote") if not in_cooldown else (tier, "cooldown")
    return tier, "hold"


def E(
    kind: str,
    sample: int,
    weight: int,
    pen: int = 0,
    tok: int = 0,
    lat: int = 0,
    tb: int | None = None,
    lb: int | None = None,
) -> dict:
    return {
        "kind": kind,
        "sample": sample,
        "weight": weight,
        "penalty": pen,
        "tokens": tok,
        "latency_ms": lat,
        "tok_base": tb,
        "lat_base": lb,
    }


GOLDEN_EVENTS = [
    E("check_pass", 1000, 2, lat=60000, lb=120000),
    E("check_pass", 1000, 2, lat=240000, lb=120000),
    E("check_fail", 0, 2, lat=120000, lb=120000),
    E("review_approved", 1000, 3, tok=6000, lat=450000, tb=12000, lb=900000),
    E("review_changes", 0, 3, tok=24000, lat=1800000, tb=12000, lb=900000),
    E("probe", 667, 4, tok=1000, lat=15000, tb=2000, lb=30000),
    E("abandon", 0, 0, pen=50),
    E("retry", 0, 0, pen=20),
]


def efficiency_bases(kind: str) -> tuple[int | None, int | None]:
    """Map an event kind to ``(tok_base, lat_base)`` from §5.3."""
    if kind in ("check_pass", "check_fail"):
        return None, LAT_BASE_MS["check"]
    if kind in ("review_approved", "review_changes"):
        return TOK_BASE["review"], LAT_BASE_MS["review_author"]
    if kind in ("review_agree", "review_disagree", "review_reversed"):
        return None, LAT_BASE_MS["review_reviewer"]
    if kind == "probe":
        return TOK_BASE["probe"], LAT_BASE_MS["probe"]
    return None, None
