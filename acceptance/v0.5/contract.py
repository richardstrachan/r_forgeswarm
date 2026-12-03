"""Frozen constants for the ForgeSwarm v0.5 contract.

The acceptance tests are the spec. A future server satisfies them by matching
these values. It must not import this module. Integer math only. Policy calls
P1–P12 in SPEC.md §15 are locked as written.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
from pathlib import Path

BASE_COMMIT = "b57a01ca3d0607ec244b9d95fa303722bf3b3828"
PUBLISHED_SPEC_SHA256 = "dea77c4563f33f09abf6576f71c512c4b350d3b8176679fa51a6758061b93c50"

SIG_SCHEME = "FS-HMAC-SHA256-v1"
LEASE_SCHEME = "fsl1"
SPEC_VERSION = "0.5"
SKEW_SECONDS = 300
NONCE_RETENTION_SECONDS = 2 * SKEW_SECONDS
BODY_CAP = 4194304
RATE_BURST_DEFAULT = 60
RATE_INTERVAL_DEFAULT = 1
ENROLL_BURST = 10
ENROLL_INTERVAL = 6
INVITE_TTL_DEFAULT = 86400
PIN_TTL_SECONDS = 86400
HSTS = "max-age=31536000"
GENESIS_HASH = "0" * 64

AGENT_RE_TEXT = r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$"
INVITE_RE_TEXT = r"^fsi1_[A-Za-z0-9_-]{43}$"
LEASE_RE_TEXT = r"^fsl1\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]{43}$"
CAP_RE_TEXT = r"^[a-z0-9][a-z0-9_-]{0,63}$"

QUOTA_KEYS = (
    "call_cap",
    "byte_cap",
    "token_cap",
    "rate_per_min",
    "rate_burst",
    "rate_interval_s",
)
INVITE_PUBLIC_KEYS = (
    "id",
    "created_at",
    "expires_at",
    "max_uses",
    "uses",
    "remaining",
    "initial_tier",
    "capabilities",
    "quota",
    "agent_id",
    "note",
    "revoked_at",
    "status",
)
ENROLL_KEYS = (
    "ok",
    "agent_id",
    "tier",
    "weight",
    "capabilities",
    "secret_epoch",
    "donor_secret",
    "signing",
    "hub_time",
)
SIGNING_HEADERS = ("X-FS-Agent", "X-FS-Timestamp", "X-FS-Nonce", "X-FS-Signature")
FED_STATE_KEYS = (
    "ok",
    "mode",
    "version",
    "ready",
    "signing_scheme",
    "lease_scheme",
    "skew_seconds",
    "nonce_retention_seconds",
    "require_https",
    "trust_proxy",
    "donors",
    "invites",
    "federated_projects",
    "events",
    "rejections",
)
FED_DONOR_KEYS = ("active", "quarantined", "revoked")
FED_INVITE_KEYS = ("active",)
FED_EVENT_KEYS = ("count", "head")
FED_HASH_FIELDS = (
    "seq",
    "kind",
    "actor",
    "agent_id",
    "subject",
    "payload",
    "prev_hash",
    "created_at",
)
FED_EVENT_KINDS = (
    "invite_created",
    "invite_revoked",
    "enrolled",
    "reenrolled",
    "donor_revoked",
    "donor_quarantined",
    "donor_restored",
    "donor_rate_set",
    "project_federation_set",
    "replay_rejected",
    "rate_limited",
    "lease_rejected",
    "agent_mismatch",
)
ENROLL_EVENT_KEYS = ("agent_id", "invite_id", "secret_epoch", "tier")
REVOKE_RESPONSE_KEYS = ("ok", "agent_id", "status", "released_tasks", "expired_probes")
READY_KEYS = ("ok", "db", "federation")
TIER_WEIGHTS = {"tier0": 1, "tier1": 2, "tier2": 4}

V05_TABLES = (
    "federation_invites",
    "federation_enrollments",
    "donor_federation",
    "federation_buckets",
    "federation_nonces",
    "federation_events",
)
V05_TASK_COLUMNS = ("lease_iteration", "lease_jti")
V05_PROJECT_COLUMNS = ("federation_required",)

LEASE_ENFORCED = ("update_task", "submit_for_review", "complete_task", "run_checks")
LEASE_ISSUING = ("claim_task", "claim_next_task", "update_task", "get_lease")
V05_TOOLS = (
    "enroll_donor",
    "get_lease",
    "get_federation",
    "verify_federation_log",
    "create_invite",
    "list_invites",
    "revoke_invite",
    "revoke_donor",
    "restore_donor",
)
V05_TOOL_SCHEMA = {
    "enroll_donor": (
        ["invite_token", "agent_id"],
        ["agent_id", "capabilities", "invite_token"],
    ),
    "get_lease": (["task_id", "agent_id"], ["agent_id", "task_id"]),
    "get_federation": ([], []),
    "verify_federation_log": ([], []),
    "create_invite": (
        [],
        [
            "agent_id",
            "capabilities",
            "expires_in_seconds",
            "initial_tier",
            "max_uses",
            "note",
            "quota",
        ],
    ),
    "list_invites": ([], ["include_inactive"]),
    "revoke_invite": (["invite_id"], ["invite_id", "reason"]),
    "revoke_donor": (["agent_id"], ["agent_id", "mode", "reason"]),
    "restore_donor": (["agent_id"], ["agent_id", "reason"]),
}

PUBLIC_READ = (
    "list_projects",
    "list_tasks",
    "get_task_graph",
    "list_decisions",
    "get_frontier_brief",
    "get_briefing",
    "get_review_queue",
    "list_discussions",
    "list_workflow_templates",
    "get_workflow_template",
    "get_retrospective",
    "get_donor",
    "artifact_get",
    "artifact_list",
    "artifact_refs",
    "artifact_diff",
    "list_proposals",
    "get_ledger",
    "verify_ledger",
    "get_probe",
    "get_routing",
    "verify_scores",
    "get_federation",
    "verify_federation_log",
)
ATTRIBUTED = (
    "submit_plan",
    "claim_task",
    "update_task",
    "complete_task",
    "submit_for_review",
    "post_review",
    "run_checks",
    "save_context",
    "record_decision",
    "open_discussion",
    "post_to_discussion",
    "resolve_discussion",
    "artifact_put",
    "artifact_promote",
    "create_proposal",
    "cast_vote",
    "start_probe",
    "submit_probe",
    "claim_next_task",
    "search_context",
    "register_agent",
    "get_lease",
)
STEWARD_ONLY = (
    "create_invite",
    "list_invites",
    "revoke_invite",
    "revoke_donor",
    "restore_donor",
)
HUB_ADMIN = ("create_project", "register_donor")
INVITE_AUTH = ("enroll_donor",)
CALLER_INDEPENDENT = ("evaluate_tiers",)

FEDERATION_DISABLED = "FEDERATION_DISABLED"
FED_PARAM_INVALID = "FED_PARAM_INVALID"
INVITE_INVALID = "INVITE_INVALID"
INVITE_EXPIRED = "INVITE_EXPIRED"
INVITE_EXHAUSTED = "INVITE_EXHAUSTED"
INVITE_REVOKED = "INVITE_REVOKED"
SIGNATURE_REQUIRED = "SIGNATURE_REQUIRED"
SIGNATURE_MALFORMED = "SIGNATURE_MALFORMED"
SIGNATURE_INVALID = "SIGNATURE_INVALID"
SIGNATURE_EXPIRED = "SIGNATURE_EXPIRED"
REPLAY_DETECTED = "REPLAY_DETECTED"
AGENT_MISMATCH = "AGENT_MISMATCH"
DONOR_REVOKED = "DONOR_REVOKED"
DONOR_QUARANTINED = "DONOR_QUARANTINED"
DONOR_NOT_FEDERATED = "DONOR_NOT_FEDERATED"
LEASE_REQUIRED = "LEASE_REQUIRED"
LEASE_INVALID = "LEASE_INVALID"
LEASE_EXPIRED = "LEASE_EXPIRED"
LEASE_SUPERSEDED = "LEASE_SUPERSEDED"
LEASE_MISMATCH = "LEASE_MISMATCH"
HOST_NOT_ALLOWED = "HOST_NOT_ALLOWED"
HTTPS_REQUIRED = "HTTPS_REQUIRED"
BODY_TOO_LARGE = "BODY_TOO_LARGE"
NOT_READY = "NOT_READY"
CONFIG_INVALID = "CONFIG_INVALID"
FEDERATION_KEY_MISSING = "FEDERATION_KEY_MISSING"
UNAUTHORIZED = "UNAUTHORIZED"
CSRF_ORIGIN = "CSRF_ORIGIN"
RATE_LIMITED = "RATE_LIMITED"
DUPLICATE = "DUPLICATE"
AGENT_UNKNOWN = "AGENT_UNKNOWN"
CALIBRATION_REQUIRED = "CALIBRATION_REQUIRED"

V05_CODES = (
    FEDERATION_DISABLED,
    FED_PARAM_INVALID,
    INVITE_INVALID,
    INVITE_EXPIRED,
    INVITE_EXHAUSTED,
    INVITE_REVOKED,
    SIGNATURE_REQUIRED,
    SIGNATURE_MALFORMED,
    SIGNATURE_INVALID,
    SIGNATURE_EXPIRED,
    REPLAY_DETECTED,
    AGENT_MISMATCH,
    DONOR_REVOKED,
    DONOR_QUARANTINED,
    DONOR_NOT_FEDERATED,
    LEASE_REQUIRED,
    LEASE_INVALID,
    LEASE_EXPIRED,
    LEASE_SUPERSEDED,
    LEASE_MISMATCH,
    HOST_NOT_ALLOWED,
    HTTPS_REQUIRED,
    BODY_TOO_LARGE,
    NOT_READY,
    CONFIG_INVALID,
    FEDERATION_KEY_MISSING,
    UNAUTHORIZED,
    CSRF_ORIGIN,
    RATE_LIMITED,
    DUPLICATE,
    AGENT_UNKNOWN,
    CALIBRATION_REQUIRED,
)

HTTP_STATUS = {
    FEDERATION_DISABLED: 409,
    FED_PARAM_INVALID: 400,
    INVITE_INVALID: 403,
    INVITE_EXPIRED: 403,
    INVITE_EXHAUSTED: 403,
    INVITE_REVOKED: 403,
    SIGNATURE_REQUIRED: 401,
    SIGNATURE_MALFORMED: 400,
    SIGNATURE_INVALID: 401,
    SIGNATURE_EXPIRED: 401,
    REPLAY_DETECTED: 401,
    AGENT_MISMATCH: 403,
    DONOR_REVOKED: 403,
    DONOR_QUARANTINED: 403,
    DONOR_NOT_FEDERATED: 404,
    LEASE_REQUIRED: 409,
    LEASE_INVALID: 409,
    LEASE_EXPIRED: 409,
    LEASE_SUPERSEDED: 409,
    LEASE_MISMATCH: 409,
    HOST_NOT_ALLOWED: 421,
    HTTPS_REQUIRED: 403,
    BODY_TOO_LARGE: 413,
    NOT_READY: 503,
    UNAUTHORIZED: 401,
    CSRF_ORIGIN: 403,
    RATE_LIMITED: 429,
    DUPLICATE: 409,
    AGENT_UNKNOWN: 404,
}

PREFLIGHT_METHODS = "GET, POST, PUT, DELETE, OPTIONS"
PREFLIGHT_HEADERS = (
    "Authorization, Content-Type, Mcp-Session-Id, MCP-Protocol-Version, "
    "X-FS-Agent, X-FS-Timestamp, X-FS-Nonce, X-FS-Signature"
)
PREFLIGHT_MAX_AGE = "600"
CSP_TEMPLATE = (
    "default-src 'none'; "
    "script-src 'nonce-{nonce}'; "
    "style-src 'nonce-{nonce}'; "
    "connect-src 'self'; img-src 'self'; base-uri 'none'; form-action 'self'"
)
FED_PANEL_TESTIDS = (
    "fed-mode",
    "fed-donors-active",
    "fed-donors-quarantined",
    "fed-donors-revoked",
    "fed-invites-active",
    "fed-events-head",
)
V04_TASK_COLUMNS = (
    "id",
    "project_id",
    "title",
    "description",
    "role",
    "priority",
    "status",
    "claimed_by",
    "lease_expires_at",
    "iteration",
    "summary",
    "artifacts",
    "check_failures",
    "approach_failures",
    "created_at",
    "updated_at",
    "min_tier",
    "required_caps",
    "planned_by",
    "claimed_at",
)

FED_ENV_VARS = (
    "FORGESWARM_FEDERATION_MODE",
    "FORGESWARM_FEDERATION_KEY_FILE",
    "FORGESWARM_FED_SKEW_SECONDS",
    "FORGESWARM_FED_RATE_BURST",
    "FORGESWARM_FED_RATE_INTERVAL_S",
    "FORGESWARM_ALLOWED_HOSTS",
    "FORGESWARM_ALLOWED_ORIGINS",
    "FORGESWARM_REQUIRE_HTTPS",
    "FORGESWARM_TRUST_PROXY",
)

# Published §11 vectors. B01 requires fed_ref.golden() to equal this dict.
GOLDEN = {
    "master_hex": "87c45b2e6bf213766338f877064e521cc5376cd83891c235925fe271504c5c2d",
    "k_enc": "bb7ebdc8a68310fb8980f21dd9be6c426f39ff04ba36645528ea223a8e227ded",
    "k_mac": "3be356e9cca989604328f36f8c217ee741b8d51b1c4f5edf0fd5e97758678817",
    "k_lease": "1c0a28cf13f209a5a5b5c604352e06856f1781b38be0b28c031298b5cd8a7c37",
    "k_invite": "9c006fa9ead4179142abd4a4169487290014fc9d078c968b1849b49312a37f75",
    "invite_token": "fsi1_ERERERERERERERERERERERERERERERERERERERERERE",
    "invite_digest": "9ef631a3f2c590e9c251035fa61ad9c1494d74e56b0d38eb0a96356388745825",
    "secret_hex": "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
    "secret_sha256": "6c86c6aac5fb24bcf5d9939cb7d7d5645ce39418f449e03b262dd4fa14b4b92b",
    "envelope": (
        "fsenc1.paWlpaWlpaWlpaWlpaWlpdPeTgNZtuMklpgQJgJfL_T6apS5KGhETXx4B49pEaztsuZnejMk"
        "Op60ahRbi3Rp6yW1PvH49SW35xTLKr2_Dwc"
    ),
    "body_sha256": "9c839b06af6d645e343b8a2005c1ef46dea777a2c548256dedf453869a9c6480",
    "canonical_sha256": "af545b09aec98e3b5569da326c5dbfe3b1f765502d434973afc364db683004da",
    "signature": "v1=5e5bf583198f935858e10a3d826648de0dd51f5ea68036e118833f9681ec65a7",
    "signature_get": "v1=ed8b3dcb5c323e5f464af2247f92b8de4145adaec3b8070065e722902bf97cd1",
    "lease_token": (
        "fsl1.eyJhIjoiZG9ub3ItYWxwaGEiLCJleHAiOjE3OTYzNDMzMDAsImkiOjMsImp0aSI6IjBmMGUwZDBj"
        "MGIwYTA5MDgwNzA2MDUwNDAzMDIwMTAwIiwicCI6NSwidCI6MTIsInYiOjF9.yiIOzGDlDZ41TgA_kHCWXxuYkpESArZI2Kezafq6I5E"
    ),
    "rate": [
        "1000:allow:0:2",
        "1000:allow:0:1",
        "1000:allow:0:0",
        "1000:deny:10:0",
        "1005:deny:5:0",
        "1010:allow:0:0",
        "1035:allow:0:1",
        "1035:allow:0:0",
        "1035:deny:5:0",
        "1036:deny:4:0",
    ],
}


def _load_v04():
    path = Path(__file__).resolve().parents[1] / "v0.4" / "contract.py"
    spec = importlib.util.spec_from_file_location("forgeswarm_v04_contract", path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load {path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


_V04 = _load_v04()
V02_TOOLS = _V04.V02_TOOLS
V03_TOOLS = _V04.V03_TOOLS
V04_TOOLS = _V04.V04_TOOLS
V03_TOOL_SCHEMA = _V04.V03_TOOL_SCHEMA
V04_TOOL_SCHEMA = _V04.V04_TOOL_SCHEMA
STATE_KEYS = _V04.STATE_KEYS
ROUTING_TOP_KEYS = _V04.ROUTING_TOP_KEYS
V03_TABLES = _V04.V03_TABLES
V04_TABLES = _V04.NEW_TABLES
PRIOR_TABLES = V03_TABLES + V04_TABLES


def canon_json(obj) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def federation_entry_hash(prev_hash: str, row: dict) -> str:
    body = {field: row[field] for field in FED_HASH_FIELDS}
    raw = prev_hash + canon_json(body)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def chain_head(rows: list[dict]) -> str:
    prev = GENESIS_HASH
    for row in rows:
        prev = federation_entry_hash(prev, row)
    return prev
