"""v0.4 store operations.

Writers that mutate probes, scores, tiers, or dispatch hold ``BEGIN IMMEDIATE``.
Helpers named ``*_locked`` assume the caller already holds that transaction.
A state transition that must stick (probe expiry, pin release) is committed
before the matching ``StoreError`` is raised.
"""

from __future__ import annotations

import json
from typing import Any, Optional

from .clock import domain_clock
from .limits import BUDGET_EXCEEDED, EARLY_STOP_K, EARLY_STOPPED_STATUS, PAUSED, coded
from .tokens import count_tokens
from .v3 import (
    AGENT_UNKNOWN,
    QUOTA_EXCEEDED,
    RATE_LIMITED,
    TIER_WEIGHTS,
    UNAUTHORIZED,
    chain_hash,
    tier_weight,
)
from .v4 import (
    ABANDON_PENALTY,
    AUTO_TIER2,
    CALIBRATION_REQUIRED,
    CHECK_FAIL_CAP_PER_TASK_ITER,
    CHECK_PASS_CAP_PER_TASK_ITER,
    CHECK_WEIGHT,
    COOLDOWN_SECONDS,
    DEMOTE,
    EARLY_STOP_PENALTY,
    GENESIS_HASH,
    K_PRIOR,
    NO_ELIGIBLE_TASK,
    PIN_NOT_FOUND,
    PRIOR_SCORE,
    PROBATION_LIMIT,
    PROBATION_MAX_ACTIVE,
    PROBE_ACTIVE,
    PROBE_ANSWER_INVALID,
    PROBE_ANSWER_MAX_BYTES,
    PROBE_CLOSED,
    PROBE_COOLDOWN,
    PROBE_EXPIRED,
    PROBE_LIMIT,
    PROBE_MAX_ATTEMPTS,
    PROBE_NOT_FOUND,
    PROBE_PASS,
    PROBE_RETRY_COOLDOWN_SECONDS,
    PROBE_TIMEOUT_SECONDS,
    PROBE_WEIGHT,
    PROMOTE,
    RETRY_PENALTY,
    REVIEWER_EVENT_WEIGHT,
    ROLE_INVALID,
    ROLES,
    SCORE_EVENT_FIELDS,
    WINDOW,
    add_seconds,
    answers_valid,
    decide,
    elapsed_ms,
    empty_score,
    eval_view,
    gen_items,
    item_scores,
    pair_weight,
    public_score,
    score_events,
    score_role,
    tier_score,
)


def _now() -> str:
    return domain_clock.now()


def _fail(code: str, detail: str):
    from .store import StoreError

    raise StoreError(coded(code, detail))


def _plain(message: str):
    from .store import StoreError

    raise StoreError(message)


def _donor(store, agent_id: str):
    if not isinstance(agent_id, str) or not agent_id:
        return None
    return store._conn.execute(
        "SELECT * FROM donors WHERE agent_id=?", (agent_id,)
    ).fetchone()


def _require_donor(store, agent_id: str):
    row = _donor(store, agent_id)
    if row is None:
        who = agent_id if isinstance(agent_id, str) and agent_id else '""'
        _fail(AGENT_UNKNOWN, f"agent {who} is not a registered donor")
    return row


def _project_open(store, project_id: int):
    row = store._conn.execute(
        "SELECT id, paused, routing_enabled FROM projects WHERE id=?",
        (project_id,),
    ).fetchone()
    if row is None:
        _plain(f"No project with id {project_id}.")
    return row


# ----------------------------------------------------------------- events


def _event_body(seq: int, fields: dict) -> dict:
    body = {
        "seq": seq,
        "agent_id": fields["agent_id"],
        "role": fields["role"],
        "project_id": fields["project_id"],
        "kind": fields["kind"],
        "source_kind": fields["source_kind"],
        "source_id": int(fields["source_id"]),
        "sample": int(fields["sample"]),
        "weight": int(fields["weight"]),
        "penalty": int(fields["penalty"]),
        "tokens": int(fields["tokens"]),
        "latency_ms": int(fields["latency_ms"]),
        "counterparty": fields["counterparty"],
        "prev_hash": fields["prev_hash"],
        "created_at": fields["created_at"],
    }
    return {key: body[key] for key in SCORE_EVENT_FIELDS}


def _refresh_score_locked(store, agent_id: str, role: str) -> dict:
    rows = store._conn.execute(
        "SELECT * FROM role_events WHERE agent_id=? AND role=? ORDER BY id",
        (agent_id, role),
    ).fetchall()
    scored = score_role(score_events(rows))
    public = public_score(scored)
    store._conn.execute(
        "INSERT INTO donor_scores (agent_id, role, n, q, eff, penalty, score)"
        " VALUES (?, ?, ?, ?, ?, ?, ?)"
        " ON CONFLICT(agent_id, role) DO UPDATE SET"
        " n=excluded.n, q=excluded.q, eff=excluded.eff,"
        " penalty=excluded.penalty, score=excluded.score",
        (
            agent_id, role, public["n"], public["q"], public["eff"],
            public["penalty"], public["score"],
        ),
    )
    return public


def _anchor_locked(store, project_id: Optional[int], agent_id: str, event_id: int) -> None:
    if project_id is None:
        return
    row = store._conn.execute(
        "SELECT routing_enabled FROM projects WHERE id=?", (project_id,)
    ).fetchone()
    if row is None or not int(row["routing_enabled"]):
        return
    from .v3ops import append_ledger

    append_ledger(store, int(project_id), "score_event", 0, agent_id, str(event_id))


def append_event_locked(store, **fields) -> int:
    """Insert one hash-chained role event and refresh that role's score.

    Caller holds the write transaction. ``project_id`` may be None.
    """
    if _donor(store, fields["agent_id"]) is None:
        return 0
    prev_row = store._conn.execute(
        "SELECT entry_hash FROM role_events ORDER BY id DESC LIMIT 1"
    ).fetchone()
    prev = prev_row["entry_hash"] if prev_row else GENESIS_HASH
    seq_row = store._conn.execute(
        "SELECT COALESCE(MAX(id), 0) AS n FROM role_events"
    ).fetchone()
    seq = int(seq_row["n"]) + 1
    created = fields.get("created_at") or _now()
    payload = {
        "agent_id": fields["agent_id"],
        "role": fields["role"],
        "project_id": fields.get("project_id"),
        "kind": fields["kind"],
        "source_kind": fields["source_kind"],
        "source_id": int(fields["source_id"]),
        "sample": int(fields["sample"]),
        "weight": int(fields["weight"]),
        "penalty": int(fields["penalty"]),
        "tokens": int(fields["tokens"]),
        "latency_ms": int(fields["latency_ms"]),
        "counterparty": fields.get("counterparty") or "",
        "prev_hash": prev,
        "created_at": created,
    }
    body = _event_body(seq, payload)
    digest = chain_hash(prev, body)
    store._conn.execute(
        "INSERT INTO role_events (id, agent_id, role, project_id, kind, source_kind,"
        " source_id, sample, weight, penalty, tokens, latency_ms, counterparty,"
        " prev_hash, entry_hash, created_at)"
        " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (
            seq, payload["agent_id"], payload["role"], payload["project_id"],
            payload["kind"], payload["source_kind"], payload["source_id"],
            payload["sample"], payload["weight"], payload["penalty"], payload["tokens"],
            payload["latency_ms"], payload["counterparty"], prev, digest, created,
        ),
    )
    _anchor_locked(store, payload["project_id"], payload["agent_id"], seq)
    _refresh_score_locked(store, payload["agent_id"], payload["role"])
    return seq


def _role_rows(store, agent_id: str, role: str) -> list:
    return store._conn.execute(
        "SELECT * FROM role_events WHERE agent_id=? AND role=? ORDER BY id",
        (agent_id, role),
    ).fetchall()


def _scores_for(store, agent_id: str) -> dict[str, dict]:
    out = {}
    for role in ROLES:
        rows = _role_rows(store, agent_id, role)
        out[role] = public_score(score_role(score_events(rows)))
    return out


def _calibration_for(store, agent_id: str) -> dict[str, dict]:
    out = {}
    for role in ROLES:
        rows = store._conn.execute(
            "SELECT status, score FROM probes WHERE agent_id=? AND role=?"
            " AND status IN ('graded', 'expired') ORDER BY id",
            (agent_id, role),
        ).fetchall()
        attempts = len(rows)
        best = None
        passed = False
        for row in rows:
            score = 0 if row["score"] is None else int(row["score"])
            if best is None or score > best:
                best = score
            if row["status"] == "graded" and score >= PROBE_PASS:
                passed = True
        if attempts == 0:
            status = "none"
        elif passed:
            status = "passed"
        else:
            status = "failed"
        out[role] = {"status": status, "best": best, "attempts": attempts}
    return out


def _any_calibrated(calibration: dict) -> bool:
    return any(row["status"] == "passed" for row in calibration.values())


def _distinct_reviewers(store, agent_id: str) -> int:
    row = store._conn.execute(
        "SELECT COUNT(DISTINCT counterparty) AS n FROM role_events"
        " WHERE agent_id=? AND kind='review_approved' AND weight>0",
        (agent_id,),
    ).fetchone()
    return int(row["n"])


# ----------------------------------------------------------------- tiers


def _cooldown_until(store, agent_id: str) -> Optional[str]:
    row = store._conn.execute(
        "SELECT cooldown_until FROM tier_state WHERE agent_id=?",
        (agent_id,),
    ).fetchone()
    if row is None or not row["cooldown_until"]:
        return None
    return row["cooldown_until"]


def _set_cooldown_locked(store, agent_id: str, until: str) -> None:
    store._conn.execute(
        "INSERT INTO tier_state (agent_id, cooldown_until) VALUES (?, ?)"
        " ON CONFLICT(agent_id) DO UPDATE SET cooldown_until=excluded.cooldown_until",
        (agent_id, until),
    )


def _in_cooldown(store, agent_id: str, now: str) -> bool:
    until = _cooldown_until(store, agent_id)
    return bool(until) and now < until


def _pin_is_active(row, now: str) -> bool:
    if row is None or row["released_at"] is not None:
        return False
    if row["expires_at"] is None:
        return True
    return now < row["expires_at"]


def _latest_pin(store, agent_id: str):
    return store._conn.execute(
        "SELECT * FROM tier_pins WHERE agent_id=? ORDER BY id DESC LIMIT 1",
        (agent_id,),
    ).fetchone()


def _active_pin(store, agent_id: str, now: str):
    rows = store._conn.execute(
        "SELECT * FROM tier_pins WHERE agent_id=? AND released_at IS NULL ORDER BY id",
        (agent_id,),
    ).fetchall()
    active = [row for row in rows if _pin_is_active(row, now)]
    return active[-1] if active else None


def _release_pin_row(store, pin_id: int, released_at: str) -> None:
    store._conn.execute(
        "UPDATE tier_pins SET released_at=? WHERE id=? AND released_at IS NULL",
        (released_at, pin_id),
    )


def release_expired_pins_locked(store, agent_id: Optional[str] = None) -> int:
    """Close pins whose deadline has arrived and start the post-pin cooldown."""
    now = _now()
    query = (
        "SELECT * FROM tier_pins WHERE released_at IS NULL AND expires_at IS NOT NULL"
    )
    args: list[Any] = []
    if agent_id is not None:
        query += " AND agent_id=?"
        args.append(agent_id)
    released = 0
    for row in store._conn.execute(query, args).fetchall():
        if now < row["expires_at"]:
            continue
        _release_pin_row(store, int(row["id"]), row["expires_at"])
        _set_cooldown_locked(
            store, row["agent_id"], add_seconds(row["expires_at"], COOLDOWN_SECONDS)
        )
        released += 1
    return released


def _snapshot(store, agent_id: str) -> str:
    scores = _scores_for(store, agent_id)
    calibration = _calibration_for(store, agent_id)
    ts, total = tier_score(scores)
    body = {
        "tier_score": ts,
        "n_total": total,
        "calibrated": _any_calibrated(calibration),
        "distinct_reviewers": _distinct_reviewers(store, agent_id),
        "scores": scores,
    }
    return json.dumps(body, sort_keys=True, separators=(",", ":"))


def _history_locked(
    store,
    agent_id: str,
    from_tier: str,
    to_tier: str,
    source: str,
    reason: str,
) -> None:
    store._conn.execute(
        "INSERT INTO tier_history (agent_id, from_tier, to_tier, source, reason,"
        " snapshot, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
        (agent_id, from_tier, to_tier, source, reason, _snapshot(store, agent_id), _now()),
    )


def _apply_auto_locked(store, agent_id: str, from_tier: str, to_tier: str, reason: str, ts: int, total: int) -> None:
    updated = store._conn.execute(
        "UPDATE donors SET tier=?, tier_source='auto' WHERE agent_id=? AND tier=?",
        (to_tier, agent_id, from_tier),
    )
    if updated.rowcount != 1:
        return
    _history_locked(store, agent_id, from_tier, to_tier, "auto", reason)
    from .v3ops import append_audit

    append_audit(
        store,
        "tier_auto_changed",
        agent_id,
        {
            "agent_id": agent_id,
            "from": from_tier,
            "to": to_tier,
            "reason": reason,
            "tier_score": int(ts),
            "n_total": int(total),
        },
    )
    _set_cooldown_locked(store, agent_id, add_seconds(_now(), COOLDOWN_SECONDS))


def evaluate_locked(store, agent_id: str) -> dict:
    """Apply at most one automatic tier step. Caller holds the transaction."""
    donor = _require_donor(store, agent_id)
    release_expired_pins_locked(store, agent_id)
    now = _now()
    scores = _scores_for(store, agent_id)
    calibration = _calibration_for(store, agent_id)
    ts, total = tier_score(scores)
    current = donor["tier"]
    # Re-read in case a concurrent evaluator already moved the row.
    fresh = _donor(store, agent_id)
    current = fresh["tier"]
    pinned = _active_pin(store, agent_id, now) is not None
    new_tier, reason = decide(
        current,
        ts,
        total,
        _any_calibrated(calibration),
        _distinct_reviewers(store, agent_id),
        _in_cooldown(store, agent_id, now),
        pinned,
        auto_tier2=bool(AUTO_TIER2),
    )
    if new_tier != current:
        _apply_auto_locked(store, agent_id, current, new_tier, reason, ts, total)
        fresh = _donor(store, agent_id)
        current = fresh["tier"]
        pinned = _active_pin(store, agent_id, _now()) is not None
        new_tier, reason = decide(
            current,
            ts,
            total,
            _any_calibrated(calibration),
            _distinct_reviewers(store, agent_id),
            _in_cooldown(store, agent_id, _now()),
            pinned,
            auto_tier2=bool(AUTO_TIER2),
        )
    return eval_view(current, reason, new_tier)


def evaluate_tiers(store, agent_id: str = "") -> dict:
    with store._immediate():
        if agent_id:
            _require_donor(store, agent_id)
            view = evaluate_locked(store, agent_id)
            return {"evaluated": [agent_id], "next_eval": view}
        rows = store._conn.execute("SELECT agent_id FROM donors ORDER BY agent_id").fetchall()
        done = []
        for row in rows:
            evaluate_locked(store, row["agent_id"])
            done.append(row["agent_id"])
        return {"evaluated": done}


def pin_tier_locked(
    store,
    agent_id: str,
    tier: str,
    source: str,
    source_ref: Optional[str],
    pin_ttl_seconds: int,
) -> dict:
    """Replace the active pin and record tier_history. No audit row.

    ``pin_ttl_seconds == 0`` is an indefinite pin. Caller holds the transaction.
    """
    donor = _require_donor(store, agent_id)
    if tier not in TIER_WEIGHTS:
        _plain("tier must be tier0, tier1, or tier2")
    now = _now()
    previous = donor["tier"]
    open_pins = store._conn.execute(
        "SELECT id FROM tier_pins WHERE agent_id=? AND released_at IS NULL",
        (agent_id,),
    ).fetchall()
    for row in open_pins:
        _release_pin_row(store, int(row["id"]), now)
    expires = None if int(pin_ttl_seconds) == 0 else add_seconds(now, int(pin_ttl_seconds))
    tier_source = "proposal" if source == "proposal" else "steward"
    store._conn.execute(
        "UPDATE donors SET tier=?, tier_source=? WHERE agent_id=?",
        (tier, tier_source, agent_id),
    )
    cur = store._conn.execute(
        "INSERT INTO tier_pins (agent_id, tier, source, source_ref, expires_at,"
        " released_at, created_at) VALUES (?, ?, ?, ?, ?, NULL, ?)",
        (agent_id, tier, source, source_ref, expires, now),
    )
    reason = "proposal_set" if source == "proposal" else "steward_set"
    _history_locked(store, agent_id, previous, tier, source, reason)
    return {
        "agent_id": agent_id,
        "tier": tier,
        "weight": tier_weight(tier),
        "pin_id": int(cur.lastrowid),
        "pin_expires_at": expires,
    }


def release_pin(store, agent_id: str) -> dict:
    missing = False
    pin_id = 0
    with store._immediate():
        now = _now()
        release_expired_pins_locked(store, agent_id)
        row = _active_pin(store, agent_id, now)
        if row is None:
            missing = True
        else:
            pin_id = int(row["id"])
            _release_pin_row(store, pin_id, now)
            _set_cooldown_locked(store, agent_id, add_seconds(now, COOLDOWN_SECONDS))
    if missing:
        _fail(PIN_NOT_FOUND, f"no active pin for {agent_id}")
    return {"agent_id": agent_id, "pin_id": pin_id, "released": True}


def tier_history(store, agent_id: str) -> list[dict]:
    rows = store._conn.execute(
        "SELECT id, agent_id, from_tier, to_tier, source, reason, snapshot, created_at"
        " FROM tier_history WHERE agent_id=? ORDER BY id",
        (agent_id,),
    ).fetchall()
    return [dict(row) for row in rows]


def set_routing(store, project_id: int, enabled: bool) -> dict:
    if not isinstance(enabled, bool):
        _plain("enabled must be a bool")
    with store._immediate():
        row = store._conn.execute(
            "SELECT id FROM projects WHERE id=?", (project_id,)
        ).fetchone()
        if row is None:
            _plain(f"No project with id {project_id}.")
        flag = 1 if enabled else 0
        store._conn.execute(
            "UPDATE projects SET routing_enabled=? WHERE id=?",
            (flag, project_id),
        )
    return {"project_id": project_id, "routing_enabled": flag}


# ----------------------------------------------------------------- probes


def _public_items(items: list[dict]) -> list[dict]:
    return [{"prompt": item["prompt"]} for item in items]


def start_probe(
    store,
    agent_id: str,
    secret: str,
    role: str,
    project_id: Optional[int] = None,
) -> dict:
    if role not in ROLES:
        _fail(ROLE_INVALID, "role must be planner, implementer, or reviewer")
    from .v3ops import assert_donor_secret

    error = None
    opened: dict | None = None
    with store._immediate():
        if _donor(store, agent_id) is None:
            error = (AGENT_UNKNOWN, f"agent {agent_id} is not a registered donor")
        else:
            try:
                assert_donor_secret(store, agent_id, secret)
            except Exception as exc:
                from .store import StoreError

                if not isinstance(exc, StoreError) or UNAUTHORIZED not in str(exc):
                    raise
                error = (UNAUTHORIZED, "donor secret rejected")
        if error is None and project_id is not None:
            found = store._conn.execute(
                "SELECT 1 FROM projects WHERE id=?", (project_id,)
            ).fetchone()
            if found is None:
                error = (None, f"No project with id {project_id}.")
        if error is None:
            active = store._conn.execute(
                "SELECT id FROM probes WHERE agent_id=? AND status='open' LIMIT 1",
                (agent_id,),
            ).fetchone()
            if active is not None:
                error = (PROBE_ACTIVE, "a probe is already open")
        if error is None:
            last = store._conn.execute(
                "SELECT closed_at FROM probes WHERE agent_id=? AND role=?"
                " AND status IN ('graded', 'expired') ORDER BY id DESC LIMIT 1",
                (agent_id, role),
            ).fetchone()
            now = _now()
            if last is not None and last["closed_at"]:
                if now < add_seconds(last["closed_at"], PROBE_RETRY_COOLDOWN_SECONDS):
                    error = (PROBE_COOLDOWN, "probe retry is cooling down")
        if error is None:
            count = store._conn.execute(
                "SELECT COUNT(*) AS n FROM probes WHERE agent_id=? AND role=?",
                (agent_id, role),
            ).fetchone()["n"]
            if int(count) >= PROBE_MAX_ATTEMPTS:
                error = (PROBE_LIMIT, "probe attempt limit reached")
            else:
                attempt = int(count) + 1
                items = gen_items(agent_id, role, attempt)
                created = _now()
                deadline = add_seconds(created, PROBE_TIMEOUT_SECONDS)
                cur = store._conn.execute(
                    "INSERT INTO probes (agent_id, role, project_id, attempt, status,"
                    " score, item_scores, items_json, created_at, deadline_at)"
                    " VALUES (?, ?, ?, ?, 'open', NULL, NULL, ?, ?, ?)",
                    (
                        agent_id, role, project_id, attempt,
                        json.dumps(items, separators=(",", ":")), created, deadline,
                    ),
                )
                opened = {
                    "probe_id": int(cur.lastrowid),
                    "role": role,
                    "attempt": attempt,
                    "deadline_at": deadline,
                    "max_answer_bytes": PROBE_ANSWER_MAX_BYTES,
                    "items": _public_items(items),
                }
    if error is not None:
        code, detail = error
        if code is None:
            _plain(detail)
        _fail(code, detail)
    return opened


def _load_probe(store, probe_id: int):
    row = store._conn.execute(
        "SELECT * FROM probes WHERE id=?", (probe_id,)
    ).fetchone()
    if row is None:
        _fail(PROBE_NOT_FOUND, f"no probe {probe_id}")
    return row


def _probe_view(row, items: Optional[list[dict]] = None) -> dict:
    scores = None
    if row["item_scores"]:
        scores = json.loads(row["item_scores"])
    score = None if row["score"] is None else int(row["score"])
    view = {
        "probe_id": int(row["id"]),
        "agent_id": row["agent_id"],
        "role": row["role"],
        "attempt": int(row["attempt"]),
        "status": row["status"],
        "score": score,
        "created_at": row["created_at"],
        "deadline_at": row["deadline_at"],
        "item_scores": scores,
    }
    if items is not None:
        view["items"] = _public_items(items)
    return view


def get_probe(store, probe_id: int) -> dict:
    row = _load_probe(store, probe_id)
    return _probe_view(row)


def _close_probe_locked(
    store,
    row,
    status: str,
    score: int,
    scores: Optional[list[int]],
    tokens: int,
    latency_ms: int,
) -> None:
    now = _now()
    store._conn.execute(
        "UPDATE probes SET status=?, score=?, item_scores=?, closed_at=? WHERE id=?",
        (
            status,
            int(score),
            None if scores is None else json.dumps(scores),
            now,
            int(row["id"]),
        ),
    )
    append_event_locked(
        store,
        agent_id=row["agent_id"],
        role=row["role"],
        project_id=row["project_id"],
        kind="probe",
        source_kind="probe",
        source_id=int(row["id"]),
        sample=int(score),
        weight=PROBE_WEIGHT,
        penalty=0,
        tokens=int(tokens),
        latency_ms=int(latency_ms),
        counterparty="",
    )
    evaluate_locked(store, row["agent_id"])


def submit_probe(store, probe_id: int, agent_id: str, secret: str, answers: object) -> dict:
    from .v3ops import assert_donor_secret

    error = None
    result = None
    with store._immediate():
        row = store._conn.execute(
            "SELECT * FROM probes WHERE id=?", (probe_id,)
        ).fetchone()
        if row is None:
            error = (PROBE_NOT_FOUND, f"no probe {probe_id}")
        elif row["agent_id"] != agent_id or _donor(store, agent_id) is None:
            error = (UNAUTHORIZED, "donor secret rejected")
        else:
            try:
                assert_donor_secret(store, agent_id, secret)
            except Exception as exc:
                from .store import StoreError

                if not isinstance(exc, StoreError) or UNAUTHORIZED not in str(exc):
                    raise
                error = (UNAUTHORIZED, "donor secret rejected")
        if error is None and row["status"] != "open":
            error = (PROBE_CLOSED, f"probe is {row['status']}")
        if error is None and not (_now() < row["deadline_at"]):
            latency = elapsed_ms(row["created_at"], _now())
            _close_probe_locked(store, row, "expired", 0, None, 0, latency)
            error = (PROBE_EXPIRED, "probe deadline passed")
        if error is None and not answers_valid(answers):
            error = (PROBE_ANSWER_INVALID, "answers must be three short strings")
        if error is None:
            items = json.loads(row["items_json"])
            per_item = item_scores(row["role"], items, answers)
            total = sum(per_item) // 3
            latency = elapsed_ms(row["created_at"], _now())
            tokens = count_tokens("\n".join(answers))
            won = store._conn.execute(
                "UPDATE probes SET status='grading' WHERE id=? AND status='open'",
                (int(row["id"]),),
            )
            if won.rowcount != 1:
                error = (PROBE_CLOSED, "probe is closed")
            else:
                row = store._conn.execute(
                    "SELECT * FROM probes WHERE id=?", (probe_id,)
                ).fetchone()
                _close_probe_locked(store, row, "graded", total, per_item, tokens, latency)
                passed = total >= PROBE_PASS
                result = {
                    "probe_id": int(probe_id),
                    "status": "graded",
                    "score": total,
                    "item_scores": per_item,
                    "passed": passed,
                    "calibrated": passed,
                }
    if error is not None:
        _fail(error[0], error[1])
    return result


# ----------------------------------------------------------------- scoring hooks


def _scored_role(store, task_row, agent_id: str) -> str:
    """Role recorded on score events.

    ``claim_next_task`` may run a ``role='any'`` task as planner, implementer,
    or reviewer. Later checks, abandons, retries, and author reviews keep that
    chosen role so the sample lands in a scored bucket.
    """
    role = task_row["role"] or "any"
    if role != "any":
        return role
    row = store._conn.execute(
        "SELECT role FROM dispatch_log WHERE task_id=? AND agent_id=? ORDER BY id DESC LIMIT 1",
        (int(task_row["id"]), agent_id),
    ).fetchone()
    if row is not None and row["role"] in ROLES:
        return row["role"]
    return role


def note_check_locked(
    store,
    task_row,
    check_id: int,
    exit_code: int,
    latency_ms: int,
    will_freeze: bool,
) -> None:
    """Attribute a check to the claimant. Caller holds the transaction."""
    agent_id = task_row["claimed_by"] or ""
    if _donor(store, agent_id) is None:
        return
    kind = "check_pass" if int(exit_code) == 0 else "check_fail"
    cap = CHECK_PASS_CAP_PER_TASK_ITER if kind == "check_pass" else CHECK_FAIL_CAP_PER_TASK_ITER
    prior = store._conn.execute(
        "SELECT COUNT(*) AS n FROM role_events re"
        " JOIN checks c ON c.id = re.source_id AND re.source_kind='check'"
        " WHERE c.task_id=? AND c.iteration=? AND re.kind=?",
        (int(task_row["id"]), int(task_row["iteration"]), kind),
    ).fetchone()["n"]
    scored_role = _scored_role(store, task_row, agent_id)
    if int(prior) < cap:
        append_event_locked(
            store,
            agent_id=agent_id,
            role=scored_role,
            project_id=int(task_row["project_id"]),
            kind=kind,
            source_kind="check",
            source_id=int(check_id),
            sample=1000 if kind == "check_pass" else 0,
            weight=CHECK_WEIGHT,
            penalty=0,
            tokens=0,
            latency_ms=int(latency_ms),
            counterparty="",
        )
    if will_freeze:
        append_event_locked(
            store,
            agent_id=agent_id,
            role=scored_role,
            project_id=int(task_row["project_id"]),
            kind="early_stop",
            source_kind="task",
            source_id=int(task_row["id"]),
            sample=0,
            weight=0,
            penalty=EARLY_STOP_PENALTY,
            tokens=0,
            latency_ms=0,
            counterparty="",
        )
    evaluate_locked(store, agent_id)


def note_retry_locked(store, task_row, submission_id: int, agent_id: str) -> None:
    if int(task_row["iteration"]) <= 0:
        return
    if _donor(store, agent_id) is None:
        return
    append_event_locked(
        store,
        agent_id=agent_id,
        role=_scored_role(store, task_row, agent_id),
        project_id=int(task_row["project_id"]),
        kind="retry",
        source_kind="submission",
        source_id=int(submission_id),
        sample=0,
        weight=0,
        penalty=RETRY_PENALTY,
        tokens=0,
        latency_ms=0,
        counterparty="",
    )
    evaluate_locked(store, agent_id)


def _author_weight(store, author: str, reviewer: str, kind: str) -> int:
    """Decay is per review kind. A reverse review of either kind halves it."""
    prior = store._conn.execute(
        "SELECT COUNT(*) AS n FROM role_events WHERE agent_id=? AND counterparty=? AND kind=?",
        (author, reviewer, kind),
    ).fetchone()["n"]
    reverse = store._conn.execute(
        "SELECT COUNT(*) AS n FROM role_events WHERE agent_id=? AND counterparty=?"
        " AND kind IN ('review_approved', 'review_changes')",
        (reviewer, author),
    ).fetchone()["n"]
    return pair_weight(int(prior), int(reverse) > 0)


def note_review_locked(
    store,
    task_row,
    author: str,
    content: str,
    review_id: int,
    reviewer: str,
    verdict: str,
) -> None:
    if not author or author == reviewer:
        return
    claimed_at = None
    if "claimed_at" in task_row.keys():
        claimed_at = task_row["claimed_at"]
    latency = elapsed_ms(claimed_at, _now()) if claimed_at else 0
    tokens = count_tokens(content or "")
    approved = verdict == "approve"
    kind = "review_approved" if approved else "review_changes"
    weight = _author_weight(store, author, reviewer, kind)
    project_id = int(task_row["project_id"])
    if _donor(store, author) is not None:
        append_event_locked(
            store,
            agent_id=author,
            role=_scored_role(store, task_row, author),
            project_id=project_id,
            kind=kind,
            source_kind="review",
            source_id=int(review_id),
            sample=1000 if approved else 0,
            weight=weight,
            penalty=0,
            tokens=tokens,
            latency_ms=latency,
            counterparty=reviewer,
        )
        evaluate_locked(store, author)
    if _donor(store, reviewer) is not None:
        append_event_locked(
            store,
            agent_id=reviewer,
            role="reviewer",
            project_id=project_id,
            kind="review_agree" if approved else "review_disagree",
            source_kind="review",
            source_id=int(review_id),
            sample=1000 if approved else 0,
            weight=REVIEWER_EVENT_WEIGHT,
            penalty=0,
            tokens=0,
            latency_ms=0,
            counterparty=author,
        )
        evaluate_locked(store, reviewer)


def note_abandon_locked(store, task_row) -> None:
    agent_id = task_row["claimed_by"] or ""
    if _donor(store, agent_id) is None:
        return
    # A passing check means the lease ended after real work, not an abandon.
    if store.has_passing_check(int(task_row["id"]), int(task_row["iteration"])):
        return
    append_event_locked(
        store,
        agent_id=agent_id,
        role=_scored_role(store, task_row, agent_id),
        project_id=int(task_row["project_id"]),
        kind="abandon",
        source_kind="lease",
        source_id=int(task_row["id"]),
        sample=0,
        weight=0,
        penalty=ABANDON_PENALTY,
        tokens=0,
        latency_ms=0,
        counterparty="",
    )
    evaluate_locked(store, agent_id)


# ----------------------------------------------------------------- dispatch


def _deps_done(store, task_id: int) -> bool:
    row = store._conn.execute(
        "SELECT COUNT(*) AS n FROM task_deps d JOIN tasks t ON t.id = d.depends_on"
        " WHERE d.task_id=? AND t.status != 'done'",
        (task_id,),
    ).fetchone()
    return int(row["n"]) == 0


def _lease_active(lease: Optional[str], now: str) -> bool:
    if lease is None:
        return False
    return now < lease or now == lease


def _role_ready(role: str, calibration: dict) -> bool:
    if role == "any":
        return _any_calibrated(calibration)
    if role not in ROLES:
        return False
    return calibration[role]["status"] == "passed"


def _affinity_for(role: str, scores: dict, calibration: dict) -> tuple[str, int]:
    if role == "any":
        best_role = ""
        best = -1
        for name in ROLES:
            if calibration[name]["status"] != "passed":
                continue
            score = int(scores[name]["score"])
            if best_role == "" or score > best or (score == best and name < best_role):
                best = score
                best_role = name
        if not best_role:
            return "any", 0
        return best_role, best
    return role, int(scores.get(role, empty_score())["score"])


def _active_claims(store, agent_id: str, now: str) -> int:
    rows = store._conn.execute(
        "SELECT lease_expires_at FROM tasks WHERE claimed_by=?"
        " AND status IN ('claimed', 'in_progress')",
        (agent_id,),
    ).fetchall()
    return sum(1 for row in rows if _lease_active(row["lease_expires_at"], now))


def _over_quota(donor) -> bool:
    cap = donor["call_cap"]
    return cap is not None and int(donor["calls_used"]) >= int(cap)


def _over_rate(store, donor, now: str) -> bool:
    cap = donor["rate_per_min"]
    if cap is None:
        return False
    from .v3 import RATE_WINDOW_SECONDS

    cutoff = add_seconds(now, -int(RATE_WINDOW_SECONDS))
    recent = store._conn.execute(
        "SELECT COUNT(*) AS n FROM claim_events WHERE agent_id=? AND created_at > ?",
        (donor["agent_id"], cutoff),
    ).fetchone()["n"]
    return int(recent) >= int(cap)


def _inspect_locked(store, agent_id: str, project_id: int) -> dict:
    """Read-only dispatch decision. Caller holds any transaction it needs."""
    donor = _donor(store, agent_id)
    if donor is None:
        return {"code": AGENT_UNKNOWN}
    project = store._conn.execute(
        "SELECT paused FROM projects WHERE id=?", (project_id,)
    ).fetchone()
    if project is None:
        return {"code": None, "plain": f"No project with id {project_id}."}
    if project["paused"]:
        return {"code": PAUSED, "detail": f"project {project_id} is paused."}
    now = _now()
    if donor["tier"] == "tier0" and _active_claims(store, agent_id, now) >= PROBATION_MAX_ACTIVE:
        return {
            "code": PROBATION_LIMIT,
            "detail": f"tier0 donor {agent_id} already holds {PROBATION_MAX_ACTIVE} task",
        }
    scores = _scores_for(store, agent_id)
    calibration = _calibration_for(store, agent_id)
    owned = set(json.loads(donor["capabilities"] or "[]"))
    have = tier_weight(donor["tier"])
    rows = store._conn.execute(
        "SELECT * FROM tasks WHERE project_id=? ORDER BY priority, id",
        (project_id,),
    ).fetchall()
    open_n = blocked = tier_n = caps_n = cal_n = 0
    eligible = []
    cal_only = []
    for task in rows:
        if task["status"] in ("done", "in_review", EARLY_STOPPED_STATUS):
            continue
        if int(task["approach_failures"]) >= EARLY_STOP_K:
            continue
        if int(task["check_failures"]) >= EARLY_STOP_K and task["status"] == EARLY_STOPPED_STATUS:
            continue
        if task["status"] in ("claimed", "in_progress"):
            if _lease_active(task["lease_expires_at"], now):
                continue
        elif task["status"] != "open":
            continue
        if int(task["check_failures"]) >= EARLY_STOP_K:
            continue
        if not _deps_done(store, int(task["id"])):
            blocked += 1
            continue
        open_n += 1
        min_tier = task["min_tier"]
        tier_fail = False
        if isinstance(min_tier, str) and min_tier.strip():
            try:
                tier_fail = have < tier_weight(min_tier)
            except KeyError:
                tier_fail = True
        required = json.loads(task["required_caps"] or "[]")
        caps_fail = any(cap not in owned for cap in required)
        cal_fail = not _role_ready(task["role"], calibration)
        if tier_fail:
            tier_n += 1
        if caps_fail:
            caps_n += 1
        if cal_fail:
            cal_n += 1
        if tier_fail or caps_fail or cal_fail:
            if cal_fail and not tier_fail and not caps_fail:
                cal_only.append(task)
            continue
        role_used, affinity = _affinity_for(task["role"], scores, calibration)
        eligible.append((task, role_used, affinity))
    if eligible:
        if _over_quota(donor):
            return {"code": QUOTA_EXCEEDED, "detail": "call cap reached"}
        if _over_rate(store, donor, now):
            return {
                "code": RATE_LIMITED,
                "detail": f"rate limit {donor['rate_per_min']} per minute",
            }
        eligible.sort(key=lambda item: (int(item[0]["priority"]), -int(item[2]), int(item[0]["id"])))
        task, role_used, affinity = eligible[0]
        return {
            "code": None,
            "task": task,
            "role": role_used,
            "affinity": int(affinity),
            "candidates": len(eligible),
        }
    if cal_only:
        cal_only.sort(key=lambda task: (int(task["priority"]), int(task["id"])))
        return {
            "code": CALIBRATION_REQUIRED,
            "detail": f"role {cal_only[0]['role']}",
        }
    detail = (
        f"open={open_n} blocked={blocked} tier={tier_n} caps={caps_n} calibration={cal_n}"
    )
    return {"code": NO_ELIGIBLE_TASK, "detail": detail}


def _dispatch_preview(store, agent_id: str, project_id: Optional[int]) -> dict:
    if project_id is not None:
        snap = _inspect_locked(store, agent_id, int(project_id))
        if snap.get("plain"):
            return {"project_id": int(project_id), "task_id": None, "role": None, "code": None}
        if snap.get("code"):
            return {
                "project_id": int(project_id),
                "task_id": None,
                "role": None,
                "code": snap["code"],
            }
        task = snap["task"]
        return {
            "project_id": int(task["project_id"]),
            "task_id": int(task["id"]),
            "role": snap["role"],
            "code": None,
        }
    projects = store._conn.execute(
        "SELECT id, paused FROM projects ORDER BY id"
    ).fetchall()
    best = None
    saw_paused = False
    for project in projects:
        if project["paused"]:
            saw_paused = True
            continue
        snap = _inspect_locked(store, agent_id, int(project["id"]))
        if snap.get("code") or "task" not in snap:
            continue
        task = snap["task"]
        rank = (int(task["priority"]), -int(snap["affinity"]), int(task["id"]))
        if best is None or rank < best[0]:
            best = (rank, snap)
    if best is None:
        code = PAUSED if saw_paused and projects else NO_ELIGIBLE_TASK
        if projects and not saw_paused:
            # Surface calibration / quota from the first live project when nothing is claimable.
            for project in projects:
                if project["paused"]:
                    continue
                snap = _inspect_locked(store, agent_id, int(project["id"]))
                if snap.get("code"):
                    code = snap["code"]
                    break
        return {"project_id": None, "task_id": None, "role": None, "code": code}
    task = best[1]["task"]
    return {
        "project_id": int(task["project_id"]),
        "task_id": int(task["id"]),
        "role": best[1]["role"],
        "code": None,
    }


def _next_eval_view(store, agent_id: str) -> dict:
    donor = _donor(store, agent_id)
    now = _now()
    scores = _scores_for(store, agent_id)
    calibration = _calibration_for(store, agent_id)
    ts, total = tier_score(scores)
    pinned = _active_pin(store, agent_id, now) is not None
    new_tier, reason = decide(
        donor["tier"],
        ts,
        total,
        _any_calibrated(calibration),
        _distinct_reviewers(store, agent_id),
        _in_cooldown(store, agent_id, now),
        pinned,
        auto_tier2=bool(AUTO_TIER2),
    )
    return eval_view(donor["tier"], reason, new_tier)


def _pin_view(store, agent_id: str) -> Optional[dict]:
    row = _active_pin(store, agent_id, _now())
    if row is None:
        return None
    return {
        "id": int(row["id"]),
        "tier": row["tier"],
        "source": row["source"],
        "expires_at": row["expires_at"],
    }


def routing_view(store, agent_id: str = "", project_id: Optional[int] = None) -> dict:
    """Public routing snapshot. Does not release pins or leases."""
    head_row = store._conn.execute(
        "SELECT entry_hash FROM role_events ORDER BY id DESC LIMIT 1"
    ).fetchone()
    head = head_row["entry_hash"] if head_row else GENESIS_HASH
    dispatch_count = store._conn.execute(
        "SELECT COUNT(*) AS n FROM dispatch_log"
    ).fetchone()["n"]
    query = "SELECT * FROM donors"
    args: list[Any] = []
    if agent_id:
        query += " WHERE agent_id=?"
        args.append(agent_id)
    query += " ORDER BY agent_id"
    donors = []
    for donor in store._conn.execute(query, args).fetchall():
        ident = donor["agent_id"]
        scores = _scores_for(store, ident)
        ts, total = tier_score(scores)
        donors.append(
            {
                "agent_id": ident,
                "tier": donor["tier"],
                "tier_source": donor["tier_source"] or "default",
                "calibration": _calibration_for(store, ident),
                "scores": scores,
                "tier_score": ts,
                "n_total": total,
                "pin": _pin_view(store, ident),
                "cooldown_until": _cooldown_until(store, ident),
                "next_eval": _next_eval_view(store, ident),
                "next_dispatch": _dispatch_preview(store, ident, project_id),
            }
        )
    return {
        "constants": {
            "window": WINDOW,
            "k_prior": K_PRIOR,
            "prior": PRIOR_SCORE,
            "cooldown_seconds": COOLDOWN_SECONDS,
            "promote": dict(PROMOTE),
            "demote": dict(DEMOTE),
        },
        "score_head": head,
        "dispatch_count": int(dispatch_count),
        "donors": donors,
    }


def claim_next_task(store, agent_id: str, project_id: int, lease_seconds: int) -> dict:
    from .v3ops import enforce_claim

    error = None
    task_id = 0
    role = ""
    affinity = 0
    candidates = 0
    dispatch_id = 0
    task_payload = None
    with store._immediate():
        if not isinstance(project_id, int) or isinstance(project_id, bool):
            error = (None, "project_id must be an int")
        else:
            project = store._conn.execute(
                "SELECT id FROM projects WHERE id=?", (project_id,)
            ).fetchone()
            if project is None:
                error = (None, f"No project with id {project_id}.")
        if error is None:
            store._release_expired_leases_sql()
            snap = _inspect_locked(store, agent_id, project_id)
            if snap.get("plain"):
                error = (None, snap["plain"])
            elif snap.get("code"):
                error = (snap["code"], snap.get("detail") or snap["code"])
            else:
                task = snap["task"]
                task_id = int(task["id"])
                role = snap["role"]
                affinity = int(snap["affinity"])
                candidates = int(snap["candidates"])
                from .store import _lease_until

                lease = _lease_until(int(lease_seconds))
                now = _now()
                caps = store._conn.execute(
                    "SELECT mission_token_cap, mission_call_cap FROM projects WHERE id=?",
                    (project_id,),
                ).fetchone()
                mission_capped = (
                    caps["mission_token_cap"] is not None
                    or caps["mission_call_cap"] is not None
                )
                if mission_capped:
                    ident = agent_id.strip() if isinstance(agent_id, str) else ""
                    registered = None
                    if ident:
                        registered = store._conn.execute(
                            "SELECT 1 FROM agents WHERE id=?", (ident,)
                        ).fetchone()
                    if registered is None:
                        who = ident or '""'
                        # Commit the lease release above. Raising here would
                        # roll the abandon penalty back with the transaction.
                        error = (
                            BUDGET_EXCEEDED,
                            f"agent {who} is not registered; claiming a capped mission"
                            " requires register_agent",
                        )
                if error is None:
                    cur = store._conn.execute(
                        "UPDATE tasks SET status='claimed', claimed_by=?, lease_expires_at=?,"
                        " claimed_at=?, updated_at=? WHERE id=? AND status='open'",
                        (agent_id, lease, now, now, task_id),
                    )
                    if cur.rowcount != 1:
                        # The row was an expired claim we just released, or it lost a race.
                        cur = store._conn.execute(
                            "UPDATE tasks SET status='claimed', claimed_by=?, lease_expires_at=?,"
                            " claimed_at=?, updated_at=? WHERE id=? AND status='open'",
                            (agent_id, lease, now, now, task_id),
                        )
                    if cur.rowcount != 1:
                        error = (
                            NO_ELIGIBLE_TASK,
                            "open=0 blocked=0 tier=0 caps=0 calibration=0",
                        )
                    else:
                        current = store._conn.execute(
                            "SELECT * FROM tasks WHERE id=?", (task_id,)
                        ).fetchone()
                        enforce_claim(store, current, agent_id)
                        logged = store._conn.execute(
                            "INSERT INTO dispatch_log (project_id, task_id, agent_id, role,"
                            " affinity, candidates, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
                            (project_id, task_id, agent_id, role, affinity, candidates, now),
                        )
                        dispatch_id = int(logged.lastrowid)
                        task_payload = store.get_task(task_id).model_dump()
    if error is not None:
        code, detail = error
        if code is None:
            _plain(detail)
        _fail(code, detail)
    store.touch_agent(agent_id)
    return {
        "task": task_payload,
        "role": role,
        "affinity": affinity,
        "candidates": candidates,
        "dispatch_id": dispatch_id,
    }


def verify_scores(store) -> dict:
    rows = store._conn.execute("SELECT * FROM role_events ORDER BY id").fetchall()
    prev = GENESIS_HASH
    for row in rows:
        if row["prev_hash"] != prev:
            return {"ok": False, "events": len(rows), "head": prev}
        body = _event_body(int(row["id"]), row)
        # sqlite gives project_id as int or None, matching the stored hash body.
        if chain_hash(prev, body) != row["entry_hash"]:
            return {"ok": False, "events": len(rows), "head": prev}
        prev = row["entry_hash"]
    head = prev if rows else GENESIS_HASH
    grouped: dict[tuple[str, str], list] = {}
    for row in rows:
        grouped.setdefault((row["agent_id"], row["role"]), []).append(row)
    cached = store._conn.execute(
        "SELECT agent_id, role, n, q, eff, penalty, score FROM donor_scores"
    ).fetchall()
    cache = {(row["agent_id"], row["role"]): public_score(row) for row in cached}
    keys = sorted(set(grouped) | set(cache))
    for agent_id, role in keys:
        live = public_score(score_role(score_events(grouped.get((agent_id, role), []))))
        have = cache.get((agent_id, role))
        if have != live:
            return {
                "ok": False,
                "events": len(rows),
                "head": head,
                "bad_agent": agent_id,
                "bad_role": role,
            }
    return {"ok": True, "events": len(rows), "head": head}


