"""v0.3 constants and pure helpers.

Mirrors the frozen acceptance contract without importing it.
"""

from __future__ import annotations

import difflib
import hashlib
import json
import re
from pathlib import Path

MAX_BLOB_BYTES = 1_048_576
MAX_PROJECT_BYTES = 67_108_864
MAX_NAME_LEN = 128
BLOB_MODE = 0o444
RATE_WINDOW_SECONDS = 60
PROPOSAL_TTL_SECONDS = 3600
GENESIS_HASH = "0" * 64

TIER_WEIGHTS = {"tier0": 1, "tier1": 2, "tier2": 4}
DEFAULT_TIER = "tier0"
LEDGER_UNITS = {
    "task": 10,
    "review": 2,
    "artifact": 1,
    "vote": 1,
    "passed_proposal": 5,
}

AGENT_UNKNOWN = "AGENT_UNKNOWN"
TIER_INSUFFICIENT = "TIER_INSUFFICIENT"
CAPABILITY_MISSING = "CAPABILITY_MISSING"
QUOTA_EXCEEDED = "QUOTA_EXCEEDED"
RATE_LIMITED = "RATE_LIMITED"
ARTIFACT_TOO_LARGE = "ARTIFACT_TOO_LARGE"
ARTIFACT_NAME = "ARTIFACT_NAME"
ARTIFACT_BINARY = "ARTIFACT_BINARY"
ARTIFACT_NOT_FOUND = "ARTIFACT_NOT_FOUND"
ARTIFACT_SHA_MISMATCH = "ARTIFACT_SHA_MISMATCH"
PROJECT_QUOTA = "PROJECT_QUOTA"
REF_INVALID = "REF_INVALID"
REF_CONFLICT = "REF_CONFLICT"
NOT_ELIGIBLE = "NOT_ELIGIBLE"
ALREADY_VOTED = "ALREADY_VOTED"
PROPOSAL_CLOSED = "PROPOSAL_CLOSED"
UNAUTHORIZED = "UNAUTHORIZED"
ROLE_CONFUSION = "ROLE_CONFUSION"
CSRF_ORIGIN = "CSRF_ORIGIN"

LEDGER_HASH_FIELDS = (
    "seq",
    "project_id",
    "kind",
    "units",
    "actor",
    "subject_id",
    "prev_hash",
    "created_at",
)
AUDIT_HASH_FIELDS = (
    "seq",
    "kind",
    "actor",
    "payload",
    "prev_hash",
    "created_at",
)

_REF_RE = re.compile(r"^[a-z0-9][a-z0-9._/-]{0,63}$")
_SHA_RE = re.compile(r"^[0-9a-f]{64}$")

V3_SCHEMA = """
CREATE TABLE IF NOT EXISTS roster (
    id INTEGER PRIMARY KEY AUTOINCREMENT
);
CREATE TABLE IF NOT EXISTS donors (
    agent_id TEXT PRIMARY KEY,
    roster_id INTEGER NOT NULL,
    secret_sha256 TEXT NOT NULL,
    tier TEXT NOT NULL DEFAULT 'tier0',
    capabilities TEXT NOT NULL DEFAULT '[]',
    call_cap INTEGER,
    byte_cap INTEGER,
    token_cap INTEGER,
    rate_per_min INTEGER,
    bytes_used INTEGER NOT NULL DEFAULT 0,
    calls_used INTEGER NOT NULL DEFAULT 0,
    tokens_used INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS claim_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    agent_id TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS blobs (
    sha256 TEXT PRIMARY KEY,
    size INTEGER NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS artifacts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id INTEGER NOT NULL REFERENCES projects(id),
    name TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    size INTEGER NOT NULL,
    author TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS refs (
    project_id INTEGER NOT NULL,
    name TEXT NOT NULL,
    artifact_id INTEGER NOT NULL,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (project_id, name)
);
CREATE TABLE IF NOT EXISTS ref_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id INTEGER NOT NULL,
    name TEXT NOT NULL,
    artifact_id INTEGER NOT NULL,
    actor TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS ledger (
    project_id INTEGER NOT NULL,
    seq INTEGER NOT NULL,
    kind TEXT NOT NULL,
    units INTEGER NOT NULL,
    actor TEXT NOT NULL,
    subject_id TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    created_at TEXT NOT NULL,
    entry_hash TEXT NOT NULL,
    PRIMARY KEY (project_id, seq)
);
CREATE TABLE IF NOT EXISTS votes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    proposal_id INTEGER NOT NULL,
    agent_id TEXT NOT NULL,
    choice TEXT NOT NULL,
    weight INTEGER NOT NULL,
    created_at TEXT NOT NULL,
    UNIQUE (proposal_id, agent_id)
);
CREATE TABLE IF NOT EXISTS audit_log (
    seq INTEGER PRIMARY KEY,
    kind TEXT NOT NULL,
    actor TEXT NOT NULL,
    payload TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    created_at TEXT NOT NULL,
    entry_hash TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS proposals (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id INTEGER NOT NULL,
    agent_id TEXT NOT NULL,
    kind TEXT NOT NULL,
    payload TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'open',
    yes_weight INTEGER NOT NULL DEFAULT 0,
    no_weight INTEGER NOT NULL DEFAULT 0,
    electorate_weight INTEGER NOT NULL,
    quorum INTEGER NOT NULL,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS proposal_electorate (
    proposal_id INTEGER NOT NULL,
    agent_id TEXT NOT NULL,
    weight INTEGER NOT NULL,
    PRIMARY KEY (proposal_id, agent_id)
);
CREATE INDEX IF NOT EXISTS idx_artifacts_project_sha ON artifacts(project_id, sha256);
CREATE INDEX IF NOT EXISTS idx_claim_events_agent ON claim_events(agent_id, created_at);
"""

IMMUTABLE_TABLES = (
    "blobs",
    "artifacts",
    "ref_history",
    "ledger",
    "votes",
    "audit_log",
)


def canonical_json(body: dict) -> str:
    return json.dumps(body, sort_keys=True, separators=(",", ":"))


def chain_hash(prev_hash: str, body: dict) -> str:
    if body.get("prev_hash") != prev_hash:
        raise ValueError("body prev_hash does not match the chain prefix")
    raw = prev_hash + canonical_json(body)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def quorum(electorate_weight: int) -> int:
    return (electorate_weight + 1) // 2


def tier_weight(tier: str) -> int:
    if tier not in TIER_WEIGHTS:
        raise KeyError(tier)
    return TIER_WEIGHTS[tier]


def ref_is_valid(ref: str) -> bool:
    if not isinstance(ref, str) or _REF_RE.fullmatch(ref) is None:
        return False
    if ".." in ref or "//" in ref or ref.endswith("/"):
        return False
    return True


def ref_requires_tier2(ref: str) -> bool:
    return ref.startswith("release/")


def sha_is_valid(sha: str) -> bool:
    return isinstance(sha, str) and _SHA_RE.fullmatch(sha) is not None


def blob_path(db_path: Path, sha: str) -> Path:
    """Lexical blob path. Does not resolve symlinks.

    ``sha`` is 64 hex characters, so the path cannot escape ``blobs/``.
    Callers must reject a symlinked ``blobs`` directory or shard before opening.
    """
    if not sha_is_valid(sha):
        raise ValueError("sha")
    return Path(db_path).parent / "blobs" / sha[:2] / sha


def text_diff(left_name: str, left: str, right_name: str, right: str) -> str:
    lines = difflib.unified_diff(
        left.splitlines(keepends=True),
        right.splitlines(keepends=True),
        fromfile=left_name,
        tofile=right_name,
    )
    return "".join(lines)


def install_immutability_triggers(conn) -> None:
    for table in IMMUTABLE_TABLES:
        conn.execute(
            f"CREATE TRIGGER IF NOT EXISTS {table}_no_update BEFORE UPDATE ON {table} "
            "BEGIN SELECT RAISE(ABORT, 'immutable'); END"
        )
        conn.execute(
            f"CREATE TRIGGER IF NOT EXISTS {table}_no_delete BEFORE DELETE ON {table} "
            "BEGIN SELECT RAISE(ABORT, 'immutable'); END"
        )
