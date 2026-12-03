"""Frozen constants for the ForgeSwarm v0.3 contract.

The acceptance tests are the spec. A future server satisfies them by matching
these values and the normative rules below. It must not import this module.

Additive over v0.2: no v0.2 tool or ``/steer/*`` route is renamed or removed.
New rejection codes are MCP tool errors whose text contains the code token
(the v0.2 ``CODE: detail`` shape). HTTP rejections are JSON
``{"ok": false, "code": "<CODE>"}`` unless a status-only rule says otherwise.

Domain clock
    With ``FORGESWARM_TEST_MODE=1`` the domain clock is frozen at process
    start, truncated to whole seconds (UTC, ``isoformat(timespec="seconds")``),
    and moves only when ``POST /steer/_test/advance`` adds ``seconds``.
    With the variable unset, that route is absent (HTTP 404) and the domain
    clock is wall time truncated to seconds.
    Rate limit: a successful claim at timestamp ``T`` counts while
    ``now < T + RATE_WINDOW_SECONDS``. ``call_cap`` is a lifetime counter of
    successful claims. ``byte_cap`` and ``token_cap`` are lifetime counters on
    ``artifact_put`` (raw byte size, and ``count_tokens`` of the decoded UTF-8
    text). ``None`` means unlimited. Rejected operations charge nothing.
    Proposal ``expires_at = created_at + PROPOSAL_TTL_SECONDS``. A still-open
    proposal closes on the next read or vote once ``now >= expires_at``.

Claim gate
    Inside the same ``BEGIN IMMEDIATE`` as the claim, when the task has
    ``min_tier`` or a non-empty ``required_caps`` or the claimant is a
    registered donor, reject with the first matching code in
    ``CLAIM_CHECK_ORDER``. Ungated claims by a non-donor stay v0.2 claims.
    ``min_tier`` / ``required_caps`` come from ``submit_plan`` task objects.
    Missing ``min_tier`` means no tier gate. ``tier0`` is the floor for a
    task that sets it. Donor tier defaults to ``tier0``. ``tier2`` is assigned
    only by steward ``POST /steer/donor-tier`` or a passed ``set_tier``
    proposal.

Artifacts
    ``data_dir`` is the parent of the SQLite file. Blob bytes live at
    ``<data_dir>/blobs/<sha[:2]>/<sha>`` with mode ``0444``. The server
    computes sha256. A second put of the same bytes does not rewrite that
    file. ``project_bytes`` is the sum of distinct blob sizes referenced by
    that project's artifact rows. The first reference in a project charges
    ``size``; a later reference charges ``0`` and still inserts a new artifact
    row. Another project's first reference charges that project. Exceeding
    ``MAX_BLOB_BYTES`` is ``ARTIFACT_TOO_LARGE``. A name that is empty or
    longer than ``MAX_NAME_LEN`` characters is ``ARTIFACT_NAME``. Exceeding
    ``MAX_PROJECT_BYTES`` is ``PROJECT_QUOTA`` and writes nothing.
    ``artifact_diff`` uses ``text_diff``. NUL or non-UTF-8 on either side is
    ``ARTIFACT_BINARY``.

Refs
    ``ref_is_valid`` is the whole grammar. Promotion is compare-and-swap on
    ``expected_current_artifact_id``: omit/null only when the ref is new;
    otherwise it must equal the current artifact id. A mismatch is
    ``REF_CONFLICT`` and changes nothing. ``release/*`` (``ref_requires_tier2``)
    requires the acting donor's tier weight to be at least ``tier2``.

Ledger and audit
    Both chains use ``chain_hash``. Genesis ``prev_hash`` is ``GENESIS_HASH``.
    ``get_ledger`` / ``GET /ledger`` and ``GET /steer/audit`` return the stored
    fields. ``verify_ledger`` and ``GET /steer/audit/verify`` recompute the
    chain. Successful claim, ``post_review``, ``artifact_put``, ``cast_vote``,
    and a proposal flipping to ``passed`` append the units in ``LEDGER_UNITS``
    in that causal order. Votes, ledger rows, audit rows, blobs, artifacts,
    and ref-history rows are insert-only: triggers named
    ``<table>_no_update`` and ``<table>_no_delete`` ``RAISE(ABORT, 'immutable')``.

Governance
    ``register_donor`` returns a one-time 64-hex secret and stores only
    ``sha256(secret)`` in ``donors.secret_sha256``. Later reads, audit
    payloads, ``/api/state``, and server logs must not contain the secret.
    A second registration is ``DUPLICATE``. Each proposal freezes the donor
    set and each donor's tier weight. Donors created afterwards are
    ``NOT_ELIGIBLE``. A second vote by the same donor is ``ALREADY_VOTED``
    even if the proposal has since closed. Early pass is ``early_pass``.
    Early reject is ``early_reject``. At expiry a still-open proposal passes
    only when ``expiry_passes`` (a tie rejects). Quorum is reported as
    ``quorum(W)`` and is not a separate expiry predicate. Steward veto sets
    ``status=vetoed`` without changing the tally and is not a vote.
    ``set_tier`` payload ``{"agent_id", "tier"}`` applies when the proposal
    passes. ``note`` payload ``{"text"}`` has no tier side effect.

Console
    ``GET /`` is vanilla HTML/JS: per-request CSP nonce on ``script-src`` and
    ``style-src`` (no ``unsafe-inline``, no external URL), ``data-testid``
    hooks, and a same-origin fetch of ``GET /api/state``. State-changing
    requests with an ``Origin`` whose netloc differs from ``Host`` return
    403 ``CSRF_ORIGIN``. A missing ``Origin`` is allowed. No response carries
    an ``Access-Control-*`` header. Cookies are never credentials.
    ``run_checks`` must not block the ASGI event loop: a sleeping command,
    and a command that itself requests ``GET /``, both leave ``GET /``
    responsive.

Bench
    ``bench_harness.py`` drives ``N >= 2`` HTTP MCP agents through register,
    claim, artifact_put, run_checks, submit_for_review, a rejected self
    review, a peer approve, promote, and verify_ledger. It does not import
    the store or open SQLite.
"""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path

MAX_BLOB_BYTES = 1_048_576
MAX_PROJECT_BYTES = 67_108_864
MAX_NAME_LEN = 128
BLOB_MODE = 0o444
REF_PATTERN = r"^[a-z0-9][a-z0-9._/-]{0,63}$"
REF_RE = re.compile(REF_PATTERN)
RATE_WINDOW_SECONDS = 60
PROPOSAL_TTL_SECONDS = 3600
SECRET_HEX_LEN = 64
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

PAUSED = "PAUSED"
AGENT_UNKNOWN = "AGENT_UNKNOWN"
TIER_INSUFFICIENT = "TIER_INSUFFICIENT"
CAPABILITY_MISSING = "CAPABILITY_MISSING"
QUOTA_EXCEEDED = "QUOTA_EXCEEDED"
RATE_LIMITED = "RATE_LIMITED"
CLAIM_CHECK_ORDER = (
    PAUSED,
    AGENT_UNKNOWN,
    TIER_INSUFFICIENT,
    CAPABILITY_MISSING,
    QUOTA_EXCEEDED,
    RATE_LIMITED,
)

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
DUPLICATE = "DUPLICATE"
UNAUTHORIZED = "UNAUTHORIZED"
ROLE_CONFUSION = "ROLE_CONFUSION"
CSRF_ORIGIN = "CSRF_ORIGIN"

DONOR_SECRET_COLUMN = "secret_sha256"
PROJECT_BYTES_COLUMN = "artifact_bytes"

IMMUTABLE_TABLES = (
    "blobs",
    "artifacts",
    "ref_history",
    "ledger",
    "votes",
    "audit_log",
)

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

V02_TOOLS = (
    "create_project",
    "submit_plan",
    "list_projects",
    "register_agent",
    "list_tasks",
    "claim_task",
    "update_task",
    "complete_task",
    "get_task_graph",
    "save_context",
    "search_context",
    "record_decision",
    "list_decisions",
    "get_frontier_brief",
    "get_briefing",
    "submit_for_review",
    "get_review_queue",
    "post_review",
    "open_discussion",
    "post_to_discussion",
    "resolve_discussion",
    "list_discussions",
    "list_workflow_templates",
    "get_workflow_template",
    "run_checks",
    "get_retrospective",
)

V02_STEER_ROUTES = (
    "/steer/tag",
    "/steer/pause",
    "/steer/resume",
    "/steer/redirect",
    "/steer/override-decision",
    "/steer/reopen-slice",
)

# method, path, credential. Path parameters use the {name} form.
V03_ROUTES = (
    ("POST", "/steer/proposals", "steward"),
    ("GET", "/steer/proposals", "steward"),
    ("GET", "/steer/proposals/{id}", "steward"),
    ("POST", "/steer/vote", "donor"),
    ("POST", "/steer/proposals/{id}/veto", "steward"),
    ("GET", "/steer/audit", "steward"),
    ("GET", "/steer/audit/verify", "steward"),
    ("POST", "/steer/donor-tier", "steward"),
    ("GET", "/ledger", "steward"),
    ("POST", "/steer/_test/advance", "steward"),
    ("PUT", "/artifacts/{sha}", "none"),
    ("GET", "/artifacts/{sha}", "none"),
    ("GET", "/api/state", "none"),
    ("GET", "/", "none"),
)

BENCH_REPORT_KEYS = (
    "agents",
    "claimed",
    "artifacts",
    "checks_passed",
    "reviews_approved",
    "self_reviews_rejected",
    "promoted_refs",
    "ledger_ok",
    "ledger_entries",
    "total_units",
    "gate_bypasses",
    "elapsed_seconds",
)

_TOKEN = re.compile(r"\w+|[^\w\s]", re.UNICODE)


def count_tokens(text: str) -> int:
    """Donor ``token_cap`` meter. Same split as the v0.2 tokenizer."""
    if not isinstance(text, str):
        raise TypeError("count_tokens() requires str")
    return len(_TOKEN.findall(text))


def canonical_json(body: dict) -> str:
    """The exact ledger/audit encoding: sort_keys and tight separators."""
    return json.dumps(body, sort_keys=True, separators=(",", ":"))


def chain_hash(prev_hash: str, body: dict) -> str:
    """sha256 of ``prev_hash`` concatenated with ``canonical_json(body)``.

    ``body`` includes ``prev_hash`` and every hashed field except
    ``entry_hash``. ``prev_hash`` is also the prefix, so both copies match.
    """
    if body.get("prev_hash") != prev_hash:
        raise ValueError("body prev_hash does not match the chain prefix")
    raw = prev_hash + canonical_json(body)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def quorum(electorate_weight: int) -> int:
    """``ceil(W/2)`` for a non-negative integer weight."""
    if electorate_weight < 0:
        raise ValueError("electorate_weight")
    return (electorate_weight + 1) // 2


def early_pass(yes_weight: int, electorate_weight: int) -> bool:
    return yes_weight * 2 > electorate_weight


def early_reject(no_weight: int, electorate_weight: int) -> bool:
    return no_weight * 2 >= electorate_weight


def expiry_passes(yes_weight: int, no_weight: int) -> bool:
    """Expiry rule: strict yes, so a tie rejects. Quorum is not re-applied."""
    return yes_weight > no_weight


def tier_weight(tier: str) -> int:
    if tier not in TIER_WEIGHTS:
        raise KeyError(tier)
    return TIER_WEIGHTS[tier]


def ref_is_valid(ref: str) -> bool:
    if not isinstance(ref, str) or REF_RE.fullmatch(ref) is None:
        return False
    if ".." in ref or "//" in ref or ref.endswith("/"):
        return False
    return True


def ref_requires_tier2(ref: str) -> bool:
    return ref.startswith("release/")


def blob_path(db_path: Path, sha: str) -> Path:
    return Path(db_path).parent / "blobs" / sha[:2] / sha


def text_diff(left_name: str, left: str, right_name: str, right: str) -> str:
    """The ``artifact_diff`` encoding. Callers have already rejected binary."""
    import difflib

    lines = difflib.unified_diff(
        left.splitlines(keepends=True),
        right.splitlines(keepends=True),
        fromfile=left_name,
        tofile=right_name,
    )
    return "".join(lines)


def trigger_names(table: str) -> tuple[str, str]:
    return (f"{table}_no_update", f"{table}_no_delete")
