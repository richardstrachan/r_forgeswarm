"""v0.3 store operations. Callers hold ``BEGIN IMMEDIATE`` when noted."""

from __future__ import annotations

import contextvars
import hashlib
import json
import os
import secrets
import sqlite3
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Optional

from .clock import domain_clock
from .limits import DUPLICATE, coded
from .tokens import count_tokens
from .v3 import (
    AGENT_UNKNOWN,
    ALREADY_VOTED,
    ARTIFACT_BINARY,
    ARTIFACT_NAME,
    ARTIFACT_NOT_FOUND,
    ARTIFACT_SHA_MISMATCH,
    ARTIFACT_TOO_LARGE,
    AUDIT_HASH_FIELDS,
    CAPABILITY_MISSING,
    DEFAULT_TIER,
    GENESIS_HASH,
    LEDGER_HASH_FIELDS,
    LEDGER_UNITS,
    MAX_BLOB_BYTES,
    MAX_NAME_LEN,
    MAX_PROJECT_BYTES,
    NOT_ELIGIBLE,
    PROJECT_QUOTA,
    PROPOSAL_CLOSED,
    PROPOSAL_TTL_SECONDS,
    QUOTA_EXCEEDED,
    RATE_LIMITED,
    RATE_WINDOW_SECONDS,
    REF_CONFLICT,
    REF_INVALID,
    TIER_INSUFFICIENT,
    TIER_WEIGHTS,
    UNAUTHORIZED,
    blob_path,
    chain_hash,
    quorum,
    ref_is_valid,
    ref_requires_tier2,
    sha_is_valid,
    text_diff,
    tier_weight,
)


def _now() -> str:
    return domain_clock.now()


def _fail(code: str, detail: str):
    from .store import StoreError

    raise StoreError(coded(code, detail))


def _plain(message: str):
    from .store import StoreError

    raise StoreError(message)


def append_ledger(store, project_id: int, kind: str, units: int, actor: str, subject_id: str) -> None:
    """Insert the next ledger row. Caller holds the write transaction."""
    row = store._conn.execute(
        "SELECT seq, entry_hash FROM ledger WHERE project_id=? ORDER BY seq DESC LIMIT 1",
        (project_id,),
    ).fetchone()
    if row is None:
        seq = 1
        prev = GENESIS_HASH
    else:
        seq = int(row["seq"]) + 1
        prev = row["entry_hash"]
    created = _now()
    body = {
        "seq": seq,
        "project_id": int(project_id),
        "kind": kind,
        "units": int(units),
        "actor": actor,
        "subject_id": str(subject_id),
        "prev_hash": prev,
        "created_at": created,
    }
    digest = chain_hash(prev, body)
    store._conn.execute(
        "INSERT INTO ledger (project_id, seq, kind, units, actor, subject_id,"
        " prev_hash, created_at, entry_hash) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (
            body["project_id"], seq, kind, body["units"], actor, body["subject_id"],
            prev, created, digest,
        ),
    )


def append_audit(store, kind: str, actor: str, payload: dict) -> None:
    """Insert the next audit row. Caller holds the write transaction."""
    row = store._conn.execute(
        "SELECT seq, entry_hash FROM audit_log ORDER BY seq DESC LIMIT 1"
    ).fetchone()
    if row is None:
        seq = 1
        prev = GENESIS_HASH
    else:
        seq = int(row["seq"]) + 1
        prev = row["entry_hash"]
    created = _now()
    body = {
        "seq": seq,
        "kind": kind,
        "actor": actor,
        "payload": payload,
        "prev_hash": prev,
        "created_at": created,
    }
    digest = chain_hash(prev, body)
    store._conn.execute(
        "INSERT INTO audit_log (seq, kind, actor, payload, prev_hash, created_at, entry_hash)"
        " VALUES (?, ?, ?, ?, ?, ?, ?)",
        (seq, kind, actor, json.dumps(payload, sort_keys=True), prev, created, digest),
    )


def enforce_claim(store, task_row, agent_id: str) -> None:
    """Quota, tier, and ledger for a claim that already won the row update.

    Caller holds the write transaction. Raising rolls the claim back.
    """
    min_tier = task_row["min_tier"] or None
    if isinstance(min_tier, str) and not min_tier.strip():
        min_tier = None
    required = json.loads(task_row["required_caps"] or "[]")
    donor = store._conn.execute(
        "SELECT * FROM donors WHERE agent_id=?", (agent_id,)
    ).fetchone()
    gated = min_tier is not None or bool(required) or donor is not None
    if gated:
        if donor is None:
            who = agent_id or '""'
            _fail(AGENT_UNKNOWN, f"agent {who} is not a registered donor")
        if min_tier is not None:
            try:
                have = tier_weight(donor["tier"])
                need = tier_weight(min_tier)
            except KeyError:
                _fail(TIER_INSUFFICIENT, f"tier {donor['tier']} is below {min_tier}")
            if have < need:
                _fail(TIER_INSUFFICIENT, f"tier {donor['tier']} is below {min_tier}")
        owned = set(json.loads(donor["capabilities"] or "[]"))
        missing = [cap for cap in required if cap not in owned]
        if missing:
            _fail(CAPABILITY_MISSING, "missing capabilities: " + ", ".join(missing))
        if donor["call_cap"] is not None and int(donor["calls_used"]) >= int(donor["call_cap"]):
            _fail(QUOTA_EXCEEDED, f"call cap {donor['call_cap']} reached")
        if donor["rate_per_min"] is not None:
            now = datetime.fromisoformat(_now())
            cutoff = (now - timedelta(seconds=RATE_WINDOW_SECONDS)).isoformat(timespec="seconds")
            recent = store._conn.execute(
                "SELECT COUNT(*) AS n FROM claim_events WHERE agent_id=? AND created_at > ?",
                (agent_id, cutoff),
            ).fetchone()["n"]
            if int(recent) >= int(donor["rate_per_min"]):
                _fail(RATE_LIMITED, f"rate limit {donor['rate_per_min']} per minute")
        store._conn.execute(
            "UPDATE donors SET calls_used=calls_used+1 WHERE agent_id=?",
            (agent_id,),
        )
        store._conn.execute(
            "INSERT INTO claim_events (agent_id, created_at) VALUES (?, ?)",
            (agent_id, _now()),
        )
    append_ledger(
        store,
        int(task_row["project_id"]),
        "task",
        LEDGER_UNITS["task"],
        agent_id,
        str(task_row["id"]),
    )


def register_donor(
    store,
    agent_id: str,
    capabilities: Optional[list[str]] = None,
    call_cap: Optional[int] = None,
    byte_cap: Optional[int] = None,
    token_cap: Optional[int] = None,
    rate_per_min: Optional[int] = None,
) -> dict:
    if not isinstance(agent_id, str) or not agent_id.strip():
        _plain("agent_id is required.")
    ident = agent_id.strip()
    caps = list(capabilities or [])
    if any(not isinstance(item, str) for item in caps):
        _plain("capabilities must be a list of strings.")
    with store._immediate():
        existing = store._conn.execute(
            "SELECT 1 FROM donors WHERE agent_id=?", (ident,)
        ).fetchone()
        if existing is not None:
            _fail(DUPLICATE, f"donor {ident} is already registered")
        secret = secrets.token_hex(32)
        digest = hashlib.sha256(secret.encode("ascii")).hexdigest()
        roster = store._conn.execute("INSERT INTO roster DEFAULT VALUES")
        store._conn.execute(
            "INSERT INTO donors (agent_id, roster_id, secret_sha256, tier, capabilities,"
            " call_cap, byte_cap, token_cap, rate_per_min, created_at)"
            " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                ident, roster.lastrowid, digest, DEFAULT_TIER, json.dumps(caps), call_cap,
                byte_cap, token_cap, rate_per_min, _now(),
            ),
        )
        append_audit(
            store,
            "donor_registered",
            ident,
            {"agent_id": ident, "tier": DEFAULT_TIER},
        )
    return {
        "agent_id": ident,
        "tier": DEFAULT_TIER,
        "weight": tier_weight(DEFAULT_TIER),
        "secret": secret,
        "capabilities": caps,
    }


def _donor_public(row) -> dict:
    caps = json.loads(row["capabilities"] or "[]")
    tier = row["tier"]
    return {
        "agent_id": row["agent_id"],
        "tier": tier,
        "weight": tier_weight(tier),
        "capabilities": caps,
        "bytes_used": int(row["bytes_used"]),
        "calls_used": int(row["calls_used"]),
        "tokens_used": int(row["tokens_used"]),
        "byte_cap": row["byte_cap"],
        "call_cap": row["call_cap"],
        "token_cap": row["token_cap"],
        "rate_per_min": row["rate_per_min"],
    }


def get_donor(store, agent_id: str) -> dict:
    row = store._conn.execute(
        "SELECT * FROM donors WHERE agent_id=?", (agent_id,)
    ).fetchone()
    if row is None:
        _fail(AGENT_UNKNOWN, f"no donor {agent_id}")
    return _donor_public(row)


def list_donors(store) -> list[dict]:
    rows = store._conn.execute("SELECT * FROM donors ORDER BY agent_id").fetchall()
    return [_donor_public(row) for row in rows]


def donor_id_for_secret(store, secret: str) -> Optional[str]:
    try:
        digest = hashlib.sha256(secret.encode("ascii")).hexdigest()
    except UnicodeEncodeError:
        return None
    row = store._conn.execute(
        "SELECT agent_id, secret_sha256 FROM donors WHERE secret_sha256=?",
        (digest,),
    ).fetchone()
    if row is None:
        return None
    return row["agent_id"]


# Set by the v0.5 tool gate when a signed donor calls cast_vote / start_probe /
# submit_probe. The request signature already proved possession of the secret.
skip_donor_secret: contextvars.ContextVar[bool] = contextvars.ContextVar(
    "forgeswarm_skip_donor_secret", default=False
)


def assert_donor_secret(store, agent_id: str, secret: str) -> None:
    if skip_donor_secret.get():
        return
    try:
        digest = hashlib.sha256(secret.encode("ascii")).hexdigest()
    except UnicodeEncodeError:
        _fail(UNAUTHORIZED, "donor secret rejected")
    row = store._conn.execute(
        "SELECT secret_sha256 FROM donors WHERE agent_id=?", (agent_id,)
    ).fetchone()
    if row is None or not _same(row["secret_sha256"], digest):
        _fail(UNAUTHORIZED, "donor secret rejected")


def _same(left: str, right: str) -> bool:
    import hmac

    return hmac.compare_digest(left, right)


def set_donor_tier(store, agent_id: str, tier: str, pin_ttl_seconds: int = 86400) -> dict:
    if tier not in TIER_WEIGHTS:
        _plain("tier must be tier0, tier1, or tier2")
    if isinstance(pin_ttl_seconds, bool) or not isinstance(pin_ttl_seconds, int):
        _plain("pin_ttl_seconds must be an int")
    if pin_ttl_seconds < 0:
        _plain("pin_ttl_seconds must be >= 0")
    from . import v4ops

    with store._immediate():
        return v4ops.pin_tier_locked(
            store, agent_id, tier, "steward", None, pin_ttl_seconds
        )


def _token_count(payload: bytes) -> int:
    try:
        text = payload.decode("utf-8")
    except UnicodeDecodeError:
        return 0
    return count_tokens(text)


def _refuse_symlink(path: Path) -> None:
    # is_symlink uses lstat and does not follow the link.
    if path.is_symlink():
        _fail(ARTIFACT_SHA_MISMATCH, "refusing to follow a symlink")


def _ensure_private_dir(path: Path) -> None:
    """Create a real directory. A symlink at this path is not followed."""
    _refuse_symlink(path)
    if not path.exists():
        path.mkdir(mode=0o700)
    _refuse_symlink(path)
    if not path.is_dir():
        _fail(ARTIFACT_SHA_MISMATCH, "blob path is not a directory")
    try:
        os.chmod(path, 0o700)
    except OSError:
        pass


def _file_matches_sha(path: Path, sha: str) -> bool:
    _refuse_symlink(path)
    if not path.is_file():
        return False
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while True:
            chunk = handle.read(1024 * 1024)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest() == sha


def _atomic_write_blob(shard: Path, final: Path, payload: bytes) -> None:
    """Write payload via a temp file, fsync, then replace. Never in place."""
    tmp = shard / f".{final.name}.{os.getpid()}.{secrets.token_hex(4)}.tmp"
    flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_BINARY", 0)
    fd = os.open(str(tmp), flags, 0o644)
    try:
        view = memoryview(payload)
        while view:
            written = os.write(fd, view)
            if written <= 0:
                raise OSError("short write")
            view = view[written:]
        os.fsync(fd)
    except Exception:
        os.close(fd)
        tmp.unlink(missing_ok=True)
        raise
    os.close(fd)
    os.chmod(tmp, 0o444)
    if final.exists() and not final.is_symlink():
        try:
            os.chmod(final, 0o644)
        except OSError:
            pass
    os.replace(tmp, final)
    os.chmod(final, 0o444)


def _place_blob(db_path, sha: str, payload: bytes) -> None:
    """Store ``payload`` at its content address without following symlinks.

    An existing file is reused only when its bytes hash to ``sha``. A mismatch
    is replaced atomically. A matching file is left untouched.
    """
    final = blob_path(db_path, sha)
    root = final.parent.parent
    shard = final.parent
    _ensure_private_dir(root)
    _ensure_private_dir(shard)
    _refuse_symlink(final)
    if final.exists():
        if _file_matches_sha(final, sha):
            return
        if not final.is_file():
            _fail(ARTIFACT_SHA_MISMATCH, "blob path is not a file")
    _atomic_write_blob(shard, final, payload)


def _check_name(name: str) -> None:
    if not isinstance(name, str) or name == "" or len(name) > MAX_NAME_LEN:
        _fail(ARTIFACT_NAME, "artifact name is empty or longer than the maximum")


def artifact_put(store, project_id: int, name: str, payload: bytes, agent_id: str) -> dict:
    _check_name(name)
    if not isinstance(payload, (bytes, bytearray)):
        _plain("artifact content must be bytes")
    payload = bytes(payload)
    if len(payload) > MAX_BLOB_BYTES:
        _fail(ARTIFACT_TOO_LARGE, f"blob is {len(payload)} bytes")
    digest = hashlib.sha256(payload).hexdigest()
    tokens = _token_count(payload)
    store.get_project(project_id)
    with store._immediate():
        donor = store._conn.execute(
            "SELECT * FROM donors WHERE agent_id=?", (agent_id,)
        ).fetchone()
        if donor is not None and donor["token_cap"] is not None:
            try:
                text = payload.decode("utf-8")
            except UnicodeDecodeError:
                _fail(ARTIFACT_BINARY, "a token cap requires utf-8 artifact text")
            tokens = count_tokens(text)
        if donor is not None:
            if (
                donor["byte_cap"] is not None
                and int(donor["bytes_used"]) + len(payload) > int(donor["byte_cap"])
            ):
                _fail(QUOTA_EXCEEDED, f"byte cap {donor['byte_cap']} reached")
            if (
                donor["token_cap"] is not None
                and int(donor["tokens_used"]) + tokens > int(donor["token_cap"])
            ):
                _fail(QUOTA_EXCEEDED, f"token cap {donor['token_cap']} reached")
        known = store._conn.execute(
            "SELECT 1 FROM artifacts WHERE project_id=? AND sha256=? LIMIT 1",
            (project_id, digest),
        ).fetchone()
        charged = 0 if known is not None else len(payload)
        project = store._conn.execute(
            "SELECT artifact_bytes FROM projects WHERE id=?", (project_id,)
        ).fetchone()
        if project is None:
            _plain(f"No project with id {project_id}.")
        if int(project["artifact_bytes"]) + charged > MAX_PROJECT_BYTES:
            _fail(PROJECT_QUOTA, "project artifact quota reached")
        blob = store._conn.execute(
            "SELECT 1 FROM blobs WHERE sha256=?", (digest,)
        ).fetchone()
        deduped = blob is not None
        created = _now()
        if not deduped:
            store._conn.execute(
                "INSERT INTO blobs (sha256, size, created_at) VALUES (?, ?, ?)",
                (digest, len(payload), created),
            )
        _place_blob(store.db_path, digest, payload)
        cur = store._conn.execute(
            "INSERT INTO artifacts (project_id, name, sha256, size, author, created_at)"
            " VALUES (?, ?, ?, ?, ?, ?)",
            (project_id, name, digest, len(payload), agent_id, created),
        )
        artifact_id = int(cur.lastrowid)
        store._conn.execute(
            "UPDATE projects SET artifact_bytes=artifact_bytes+? WHERE id=?",
            (charged, project_id),
        )
        if donor is not None:
            store._conn.execute(
                "UPDATE donors SET bytes_used=bytes_used+?, tokens_used=tokens_used+?"
                " WHERE agent_id=?",
                (len(payload), tokens, agent_id),
            )
        project_bytes = int(project["artifact_bytes"]) + charged
        append_ledger(
            store, project_id, "artifact", LEDGER_UNITS["artifact"], agent_id, str(artifact_id)
        )
    return {
        "id": artifact_id,
        "project_id": project_id,
        "name": name,
        "author": agent_id,
        "sha256": digest,
        "size": len(payload),
        "deduped": deduped,
        "bytes_charged": charged,
        "project_bytes": project_bytes,
        "max_blob_bytes": MAX_BLOB_BYTES,
        "max_project_bytes": MAX_PROJECT_BYTES,
        "max_name_len": MAX_NAME_LEN,
    }


def store_blob(store, sha: str, payload: bytes) -> dict:
    payload = bytes(payload)
    if not sha_is_valid(sha) or hashlib.sha256(payload).hexdigest() != sha:
        _fail(ARTIFACT_SHA_MISMATCH, "path sha does not match the body")
    if len(payload) > MAX_BLOB_BYTES:
        _fail(ARTIFACT_TOO_LARGE, f"blob is {len(payload)} bytes")
    with store._immediate():
        blob = store._conn.execute(
            "SELECT 1 FROM blobs WHERE sha256=?", (sha,)
        ).fetchone()
        deduped = blob is not None
        if not deduped:
            store._conn.execute(
                "INSERT INTO blobs (sha256, size, created_at) VALUES (?, ?, ?)",
                (sha, len(payload), _now()),
            )
        _place_blob(store.db_path, sha, payload)
    return {"sha256": sha, "deduped": deduped, "size": len(payload)}


def read_blob(store, sha: str) -> bytes:
    if not sha_is_valid(sha):
        _fail(ARTIFACT_NOT_FOUND, "unknown blob")
    row = store._conn.execute(
        "SELECT 1 FROM blobs WHERE sha256=?", (sha,)
    ).fetchone()
    path = blob_path(store.db_path, sha)
    if row is None:
        _fail(ARTIFACT_NOT_FOUND, "unknown blob")
    _refuse_symlink(path.parent.parent)
    _refuse_symlink(path.parent)
    _refuse_symlink(path)
    if not path.is_file():
        _fail(ARTIFACT_NOT_FOUND, "unknown blob")
    payload = path.read_bytes()
    if hashlib.sha256(payload).hexdigest() != sha:
        _fail(ARTIFACT_SHA_MISMATCH, "stored blob bytes do not match sha256")
    return payload


def artifact_get(store, sha256: str) -> dict:
    payload = read_blob(store, sha256)
    import base64

    return {
        "sha256": sha256,
        "size": len(payload),
        "content_b64": base64.b64encode(payload).decode("ascii"),
    }


def artifact_list(store, project_id: int) -> list[dict]:
    store.get_project(project_id)
    rows = store._conn.execute(
        "SELECT id, project_id, name, sha256, size, author, created_at"
        " FROM artifacts WHERE project_id=? ORDER BY id",
        (project_id,),
    ).fetchall()
    return [dict(row) for row in rows]


def artifact_promote(
    store,
    project_id: int,
    ref: str,
    artifact_id: int,
    agent_id: str,
    expected_current_artifact_id: Optional[int] = None,
) -> dict:
    if not ref_is_valid(ref):
        _fail(REF_INVALID, "ref does not match the grammar")
    with store._immediate():
        art = store._conn.execute(
            "SELECT id FROM artifacts WHERE id=? AND project_id=?",
            (artifact_id, project_id),
        ).fetchone()
        if art is None:
            _fail(ARTIFACT_NOT_FOUND, "artifact is not in this project")
        if ref_requires_tier2(ref):
            donor = store._conn.execute(
                "SELECT tier FROM donors WHERE agent_id=?", (agent_id,)
            ).fetchone()
            weight = tier_weight(donor["tier"]) if donor is not None else 0
            if weight < tier_weight("tier2"):
                _fail(TIER_INSUFFICIENT, "release refs require tier2")
        current = store._conn.execute(
            "SELECT artifact_id FROM refs WHERE project_id=? AND name=?",
            (project_id, ref),
        ).fetchone()
        current_id = int(current["artifact_id"]) if current is not None else None
        if expected_current_artifact_id is None:
            if current_id is not None:
                _fail(REF_CONFLICT, "ref already points at an artifact")
        elif current_id != int(expected_current_artifact_id):
            _fail(REF_CONFLICT, "ref moved")
        created = _now()
        if current is None:
            store._conn.execute(
                "INSERT INTO refs (project_id, name, artifact_id, updated_at)"
                " VALUES (?, ?, ?, ?)",
                (project_id, ref, artifact_id, created),
            )
        else:
            store._conn.execute(
                "UPDATE refs SET artifact_id=?, updated_at=? WHERE project_id=? AND name=?",
                (artifact_id, created, project_id, ref),
            )
        store._conn.execute(
            "INSERT INTO ref_history (project_id, name, artifact_id, actor, created_at)"
            " VALUES (?, ?, ?, ?, ?)",
            (project_id, ref, artifact_id, agent_id, created),
        )
    return {
        "project_id": project_id,
        "ref": ref,
        "artifact_id": artifact_id,
        "previous_artifact_id": current_id,
    }


def artifact_refs(store, project_id: int) -> list[dict]:
    store.get_project(project_id)
    rows = store._conn.execute(
        "SELECT project_id, name, artifact_id FROM refs WHERE project_id=? ORDER BY name",
        (project_id,),
    ).fetchall()
    return [dict(row) for row in rows]


def _load_artifact_text(store, project_id: int, artifact_id: int):
    row = store._conn.execute(
        "SELECT id, name, sha256 FROM artifacts WHERE id=? AND project_id=?",
        (artifact_id, project_id),
    ).fetchone()
    if row is None:
        _fail(ARTIFACT_NOT_FOUND, "artifact is not in this project")
    payload = read_blob(store, row["sha256"])
    if b"\x00" in payload:
        _fail(ARTIFACT_BINARY, "artifact is binary")
    try:
        text = payload.decode("utf-8")
    except UnicodeDecodeError:
        _fail(ARTIFACT_BINARY, "artifact is binary")
    return row["name"], text


def artifact_diff(store, project_id: int, left_id: int, right_id: int) -> dict:
    store.get_project(project_id)
    left_name, left = _load_artifact_text(store, project_id, left_id)
    right_name, right = _load_artifact_text(store, project_id, right_id)
    return {
        "binary": False,
        "diff": text_diff(left_name, left, right_name, right),
        "left_id": left_id,
        "right_id": right_id,
    }


def _apply_pass(store, proposal) -> None:
    if proposal["kind"] != "set_tier":
        return
    payload = json.loads(proposal["payload"])
    agent_id = payload.get("agent_id")
    tier = payload.get("tier")
    if not isinstance(agent_id, str) or tier not in TIER_WEIGHTS:
        return
    from . import v4ops

    # A passed set_tier pins the tier. ttl 0 does not expire.
    v4ops.pin_tier_locked(store, agent_id, tier, "proposal", str(proposal["id"]), 0)


def _expire_open(store, project_id: Optional[int] = None, proposal_id: Optional[int] = None) -> None:
    """Close due proposals. Caller holds the write transaction."""
    query = "SELECT * FROM proposals WHERE status='open'"
    args: list[Any] = []
    if project_id is not None:
        query += " AND project_id=?"
        args.append(project_id)
    if proposal_id is not None:
        query += " AND id=?"
        args.append(proposal_id)
    now = _now()
    rows = store._conn.execute(query, args).fetchall()
    for row in rows:
        if now < row["expires_at"]:
            continue
        status = "passed" if int(row["yes_weight"]) > int(row["no_weight"]) else "rejected"
        cur = store._conn.execute(
            "UPDATE proposals SET status=? WHERE id=? AND status='open'",
            (status, row["id"]),
        )
        if cur.rowcount != 1 or status != "passed":
            continue
        _apply_pass(store, row)
        append_ledger(
            store,
            int(row["project_id"]),
            "passed_proposal",
            LEDGER_UNITS["passed_proposal"],
            row["agent_id"],
            str(row["id"]),
        )


def _electorate(store, proposal_id: int) -> list[dict]:
    rows = store._conn.execute(
        "SELECT agent_id, weight FROM proposal_electorate WHERE proposal_id=? ORDER BY agent_id",
        (proposal_id,),
    ).fetchall()
    return [{"agent_id": row["agent_id"], "weight": int(row["weight"])} for row in rows]


def _proposal_dict(store, row) -> dict:
    return {
        "id": int(row["id"]),
        "project_id": int(row["project_id"]),
        "agent_id": row["agent_id"],
        "kind": row["kind"],
        "payload": json.loads(row["payload"]),
        "status": row["status"],
        "yes_weight": int(row["yes_weight"]),
        "no_weight": int(row["no_weight"]),
        "electorate_weight": int(row["electorate_weight"]),
        "quorum": int(row["quorum"]),
        "created_at": row["created_at"],
        "expires_at": row["expires_at"],
        "electorate": _electorate(store, int(row["id"])),
    }


def create_proposal(store, project_id: int, agent_id: str, kind: str, payload: dict) -> dict:
    store.get_project(project_id)
    if kind not in ("note", "set_tier"):
        _plain("kind must be 'note' or 'set_tier'")
    if not isinstance(payload, dict):
        _plain("payload must be an object")
    if kind == "set_tier":
        if payload.get("tier") not in TIER_WEIGHTS:
            _plain("tier must be tier0, tier1, or tier2")
        if not isinstance(payload.get("agent_id"), str) or not payload["agent_id"]:
            _plain("set_tier payload requires agent_id")
    encoded = json.dumps(payload, sort_keys=True)
    with store._immediate():
        project_row = store._conn.execute(
            "SELECT roster_id FROM projects WHERE id=?", (project_id,)
        ).fetchone()
        if project_row is None or project_row["roster_id"] is None:
            _plain(f"No project with id {project_id}.")
        # Donors registered after this project. acceptance/v0.3/test_c_steering.py
        # requires a later project's electorate to exclude donors from earlier
        # projects (electorate_weight == 2, not every row in donors). Donors
        # created after this insert are absent and therefore NOT_ELIGIBLE.
        donors = store._conn.execute(
            "SELECT agent_id, tier FROM donors WHERE roster_id > ? ORDER BY agent_id",
            (project_row["roster_id"],),
        ).fetchall()
        weights = {row["agent_id"]: tier_weight(row["tier"]) for row in donors}
        if agent_id not in weights:
            _fail(AGENT_UNKNOWN, f"no donor {agent_id}")
        created = _now()
        expires = (
            datetime.fromisoformat(created) + timedelta(seconds=PROPOSAL_TTL_SECONDS)
        ).isoformat(timespec="seconds")
        total = sum(weights.values())
        need = quorum(total)
        cur = store._conn.execute(
            "INSERT INTO proposals (project_id, agent_id, kind, payload, status,"
            " yes_weight, no_weight, electorate_weight, quorum, created_at, expires_at)"
            " VALUES (?, ?, ?, ?, 'open', 0, 0, ?, ?, ?, ?)",
            (project_id, agent_id, kind, encoded, total, need, created, expires),
        )
        proposal_id = int(cur.lastrowid)
        for member, weight in weights.items():
            store._conn.execute(
                "INSERT INTO proposal_electorate (proposal_id, agent_id, weight)"
                " VALUES (?, ?, ?)",
                (proposal_id, member, weight),
            )
        append_audit(
            store,
            "proposal_created",
            agent_id,
            {"proposal_id": proposal_id, "project_id": project_id, "kind": kind},
        )
        row = store._conn.execute(
            "SELECT * FROM proposals WHERE id=?", (proposal_id,)
        ).fetchone()
        return _proposal_dict(store, row)


def cast_vote(store, proposal_id: int, agent_id: str, choice: str) -> dict:
    if choice not in ("yes", "no"):
        _plain("choice must be 'yes' or 'no'")
    # Expiry is committed even when the vote itself is rejected. Raising inside
    # the transaction would roll the closure (and a passed set_tier) back.
    rejection: tuple[Optional[str], str] | None = None
    result: dict | None = None
    with store._immediate():
        _expire_open(store, proposal_id=proposal_id)
        existing = store._conn.execute(
            "SELECT 1 FROM votes WHERE proposal_id=? AND agent_id=?",
            (proposal_id, agent_id),
        ).fetchone()
        member = store._conn.execute(
            "SELECT weight FROM proposal_electorate WHERE proposal_id=? AND agent_id=?",
            (proposal_id, agent_id),
        ).fetchone()
        proposal = store._conn.execute(
            "SELECT * FROM proposals WHERE id=?", (proposal_id,)
        ).fetchone()
        if existing is not None:
            rejection = (ALREADY_VOTED, "this donor already voted")
        elif proposal is None:
            rejection = (None, f"No proposal with id {proposal_id}.")
        elif member is None:
            rejection = (NOT_ELIGIBLE, "donor is not in the frozen electorate")
        elif proposal["status"] != "open":
            rejection = (PROPOSAL_CLOSED, f"proposal is {proposal['status']}")
        else:
            weight = int(member["weight"])
            yes = int(proposal["yes_weight"])
            no = int(proposal["no_weight"])
            if choice == "yes":
                yes += weight
            else:
                no += weight
            electorate = int(proposal["electorate_weight"])
            status = "open"
            if yes * 2 > electorate:
                status = "passed"
            elif no * 2 >= electorate:
                status = "rejected"
            # Keep a committed expiry if the vote insert loses a race.
            store._conn.execute("SAVEPOINT vote_attempt")
            try:
                store._conn.execute(
                    "INSERT INTO votes (proposal_id, agent_id, choice, weight, created_at)"
                    " VALUES (?, ?, ?, ?, ?)",
                    (proposal_id, agent_id, choice, weight, _now()),
                )
                updated = store._conn.execute(
                    "UPDATE proposals SET yes_weight=?, no_weight=?, status=?"
                    " WHERE id=? AND status='open'",
                    (yes, no, status, proposal_id),
                )
                if updated.rowcount != 1:
                    store._conn.execute("ROLLBACK TO vote_attempt")
                    rejection = (PROPOSAL_CLOSED, "proposal is closed")
                else:
                    append_ledger(
                        store,
                        int(proposal["project_id"]),
                        "vote",
                        LEDGER_UNITS["vote"],
                        agent_id,
                        str(proposal_id),
                    )
                    append_audit(
                        store,
                        "vote_cast",
                        agent_id,
                        {
                            "proposal_id": int(proposal_id),
                            "agent_id": agent_id,
                            "choice": choice,
                            "weight": weight,
                        },
                    )
                    if status == "passed":
                        _apply_pass(store, proposal)
                        append_ledger(
                            store,
                            int(proposal["project_id"]),
                            "passed_proposal",
                            LEDGER_UNITS["passed_proposal"],
                            proposal["agent_id"],
                            str(proposal_id),
                        )
                    store._conn.execute("RELEASE vote_attempt")
                    result = {
                        "proposal_id": int(proposal_id),
                        "status": status,
                        "weight": weight,
                        "yes_weight": yes,
                        "no_weight": no,
                        "choice": choice,
                    }
            except sqlite3.IntegrityError:
                store._conn.execute("ROLLBACK TO vote_attempt")
                rejection = (ALREADY_VOTED, "this donor already voted")
    if rejection is not None:
        code, detail = rejection
        if code is None:
            _plain(detail)
        _fail(code, detail)
    return result


def list_proposals(store, project_id: int) -> list[dict]:
    store.get_project(project_id)
    with store._immediate():
        _expire_open(store, project_id=project_id)
        rows = store._conn.execute(
            "SELECT * FROM proposals WHERE project_id=? ORDER BY id",
            (project_id,),
        ).fetchall()
        return [_proposal_dict(store, row) for row in rows]


def get_proposal(store, proposal_id: int) -> dict:
    with store._immediate():
        _expire_open(store, proposal_id=proposal_id)
        row = store._conn.execute(
            "SELECT * FROM proposals WHERE id=?", (proposal_id,)
        ).fetchone()
        if row is None:
            _plain(f"No proposal with id {proposal_id}.")
        return _proposal_dict(store, row)


def veto_proposal(store, proposal_id: int) -> dict:
    """Veto a row that is still open, including one past expires_at.

    Expiring first would mark a winning tally passed and then roll that write
    back when the veto raises PROPOSAL_CLOSED. The steward's veto has to stick.
    """
    with store._immediate():
        row = store._conn.execute(
            "SELECT * FROM proposals WHERE id=?", (proposal_id,)
        ).fetchone()
        if row is None:
            _plain(f"No proposal with id {proposal_id}.")
        if row["status"] != "open":
            _fail(PROPOSAL_CLOSED, f"proposal is {row['status']}")
        cur = store._conn.execute(
            "UPDATE proposals SET status='vetoed' WHERE id=? AND status='open'",
            (proposal_id,),
        )
        if cur.rowcount != 1:
            _fail(PROPOSAL_CLOSED, "proposal is closed")
        return {
            "proposal_id": int(proposal_id),
            "status": "vetoed",
            "yes_weight": int(row["yes_weight"]),
            "no_weight": int(row["no_weight"]),
        }


def _ledger_entry(row) -> dict:
    return {
        "seq": int(row["seq"]),
        "project_id": int(row["project_id"]),
        "kind": row["kind"],
        "units": int(row["units"]),
        "actor": row["actor"],
        "subject_id": row["subject_id"],
        "prev_hash": row["prev_hash"],
        "created_at": row["created_at"],
        "entry_hash": row["entry_hash"],
    }


def get_ledger(store, project_id: int) -> dict:
    store.get_project(project_id)
    rows = store._conn.execute(
        "SELECT * FROM ledger WHERE project_id=? ORDER BY seq",
        (project_id,),
    ).fetchall()
    entries = [_ledger_entry(row) for row in rows]
    total = sum(entry["units"] for entry in entries)
    head = entries[-1]["entry_hash"] if entries else GENESIS_HASH
    return {"entries": entries, "head": head, "total_units": total}


def verify_ledger(store, project_id: int) -> dict:
    ledger = get_ledger(store, project_id)
    prev = GENESIS_HASH
    for entry in ledger["entries"]:
        if entry["prev_hash"] != prev:
            return {"ok": False, "bad_seq": entry["seq"]}
        body = {key: entry[key] for key in LEDGER_HASH_FIELDS}
        if chain_hash(prev, body) != entry["entry_hash"]:
            return {"ok": False, "bad_seq": entry["seq"]}
        prev = entry["entry_hash"]
    return {"ok": True, "head": ledger["head"], "entries": len(ledger["entries"])}


def _audit_entry(row) -> dict:
    return {
        "seq": int(row["seq"]),
        "kind": row["kind"],
        "actor": row["actor"],
        "payload": json.loads(row["payload"]),
        "prev_hash": row["prev_hash"],
        "created_at": row["created_at"],
        "entry_hash": row["entry_hash"],
    }


def get_audit(store) -> dict:
    rows = store._conn.execute("SELECT * FROM audit_log ORDER BY seq").fetchall()
    entries = [_audit_entry(row) for row in rows]
    head = entries[-1]["entry_hash"] if entries else GENESIS_HASH
    return {"entries": entries, "head": head}


def verify_audit(store) -> dict:
    audit = get_audit(store)
    prev = GENESIS_HASH
    for entry in audit["entries"]:
        if entry["prev_hash"] != prev:
            return {"ok": False, "bad_seq": entry["seq"], "entries": len(audit["entries"])}
        body = {key: entry[key] for key in AUDIT_HASH_FIELDS}
        if chain_hash(prev, body) != entry["entry_hash"]:
            return {"ok": False, "bad_seq": entry["seq"], "entries": len(audit["entries"])}
        prev = entry["entry_hash"]
    return {"ok": True, "head": audit["head"], "entries": len(audit["entries"])}


def console_state(store) -> dict:
    with store._immediate():
        _expire_open(store)
        projects = []
        for row in store._conn.execute("SELECT * FROM projects ORDER BY id"):
            projects.append(
                {
                    "id": int(row["id"]),
                    "goal": row["goal"],
                    "constraints": row["constraints"],
                    "status": row["status"],
                    "paused": bool(row["paused"]),
                    "steering": row["steering"],
                    "created_at": row["created_at"],
                    "artifact_bytes": int(row["artifact_bytes"]),
                }
            )
        donors = list_donors(store)
        proposals = []
        for row in store._conn.execute("SELECT * FROM proposals ORDER BY id"):
            proposals.append(_proposal_dict(store, row))
        artifacts = [
            dict(row)
            for row in store._conn.execute(
                "SELECT id, project_id, name, sha256, size, author, created_at"
                " FROM artifacts ORDER BY id"
            )
        ]
        refs = [
            dict(row)
            for row in store._conn.execute(
                "SELECT project_id, name, artifact_id FROM refs ORDER BY project_id, name"
            )
        ]
        heads = []
        for project in projects:
            ledger = get_ledger(store, project["id"])
            heads.append(
                {
                    "project_id": project["id"],
                    "head": ledger["head"],
                    "total_units": ledger["total_units"],
                    "entries": len(ledger["entries"]),
                }
            )
    return {
        "projects": projects,
        "donors": donors,
        "proposals": proposals,
        "artifacts": artifacts,
        "refs": refs,
        "ledgers": heads,
    }
