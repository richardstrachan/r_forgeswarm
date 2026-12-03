"""Frozen constants for the ForgeSwarm v0.4 contract.

The acceptance tests are the spec. A future server satisfies them by matching
these values. It must not import this module. Integer math only.
"""

from __future__ import annotations

import hashlib
import json
import re

ROLES = ("planner", "implementer", "reviewer")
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
CHECK_FAIL_CAP_PER_TASK_ITER = 3
PROBE_SUITE = "fs-probe-v0.4"
PROBE_ITEMS = 3
PROBE_PASS = 600
PROBE_TIMEOUT_SECONDS = 300
PROBE_RETRY_COOLDOWN_SECONDS = 600
PROBE_MAX_ATTEMPTS = 3
PROBE_PROMPT_MAX_TOKENS = 400
PROBE_ANSWER_MAX_BYTES = 2048
PROBE_ANSWER_ITEM_MAX_BYTES = 512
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

PAUSED = "PAUSED"
AGENT_UNKNOWN = "AGENT_UNKNOWN"
UNAUTHORIZED = "UNAUTHORIZED"
QUOTA_EXCEEDED = "QUOTA_EXCEEDED"
RATE_LIMITED = "RATE_LIMITED"
CSRF_ORIGIN = "CSRF_ORIGIN"

V04_CODES = (
    ROLE_INVALID,
    PROBE_NOT_FOUND,
    PROBE_ACTIVE,
    PROBE_COOLDOWN,
    PROBE_LIMIT,
    PROBE_EXPIRED,
    PROBE_CLOSED,
    PROBE_ANSWER_INVALID,
    CALIBRATION_REQUIRED,
    PROBATION_LIMIT,
    NO_ELIGIBLE_TASK,
    PIN_NOT_FOUND,
    PAUSED,
    AGENT_UNKNOWN,
    UNAUTHORIZED,
    QUOTA_EXCEEDED,
    RATE_LIMITED,
    CSRF_ORIGIN,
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
V03_TOOLS = V02_TOOLS + (
    "register_donor",
    "get_donor",
    "artifact_put",
    "artifact_get",
    "artifact_list",
    "artifact_promote",
    "artifact_refs",
    "artifact_diff",
    "create_proposal",
    "cast_vote",
    "list_proposals",
    "get_ledger",
    "verify_ledger",
)
V04_TOOLS = (
    "start_probe",
    "submit_probe",
    "get_probe",
    "claim_next_task",
    "get_routing",
    "evaluate_tiers",
    "verify_scores",
)

# Required argument names and property names frozen from v0.3 main.
# submit_plan gains optional agent_id in v0.4; required stays the same.
V03_TOOL_SCHEMA = {
    "artifact_diff": (["project_id", "left_id", "right_id"], ["left_id", "project_id", "right_id"]),
    "artifact_get": (["sha256"], ["sha256"]),
    "artifact_list": (["project_id"], ["project_id"]),
    "artifact_promote": (
        ["project_id", "ref", "artifact_id", "agent_id"],
        ["agent_id", "artifact_id", "expected_current_artifact_id", "project_id", "ref"],
    ),
    "artifact_put": (
        ["project_id", "name", "content_b64", "agent_id"],
        ["agent_id", "content_b64", "name", "project_id"],
    ),
    "artifact_refs": (["project_id"], ["project_id"]),
    "cast_vote": (
        ["proposal_id", "agent_id", "secret", "choice"],
        ["agent_id", "choice", "proposal_id", "secret"],
    ),
    "claim_task": (["task_id", "agent_id"], ["agent_id", "lease_seconds", "task_id"]),
    "complete_task": (
        ["task_id", "agent_id", "summary"],
        ["agent_id", "artifacts", "summary", "task_id"],
    ),
    "create_project": (
        ["goal"],
        ["constraints", "goal", "mission_call_cap", "mission_token_cap"],
    ),
    "create_proposal": (
        ["project_id", "agent_id", "kind", "payload"],
        ["agent_id", "kind", "payload", "project_id"],
    ),
    "get_briefing": (["task_id"], ["task_id"]),
    "get_donor": (["agent_id"], ["agent_id"]),
    "get_frontier_brief": (["project_id"], ["project_id"]),
    "get_ledger": (["project_id"], ["project_id"]),
    "get_retrospective": (["project_id"], ["project_id"]),
    "get_review_queue": (["project_id"], ["project_id"]),
    "get_task_graph": (["project_id"], ["project_id"]),
    "get_workflow_template": (["name"], ["name"]),
    "list_decisions": (["project_id"], ["project_id"]),
    "list_discussions": (["project_id"], ["include_posts", "project_id", "status"]),
    "list_projects": ([], []),
    "list_proposals": (["project_id"], ["project_id"]),
    "list_tasks": (["project_id"], ["project_id", "ready_only", "status"]),
    "list_workflow_templates": ([], []),
    "open_discussion": (["project_id", "topic"], ["agent_id", "project_id", "topic"]),
    "post_review": (
        ["submission_id", "agent_id", "verdict"],
        ["agent_id", "comments", "submission_id", "verdict"],
    ),
    "post_to_discussion": (
        ["discussion_id", "agent_id", "position"],
        ["agent_id", "discussion_id", "position"],
    ),
    "record_decision": (
        ["project_id", "decision"],
        ["agent_id", "decision", "project_id", "rationale"],
    ),
    "register_agent": (
        ["agent_id"],
        ["agent_id", "call_cap", "capabilities", "role", "token_cap"],
    ),
    "register_donor": (
        ["agent_id"],
        ["agent_id", "byte_cap", "call_cap", "capabilities", "rate_per_min", "token_cap"],
    ),
    "resolve_discussion": (
        ["discussion_id", "agent_id", "resolution"],
        ["agent_id", "discussion_id", "rationale", "resolution"],
    ),
    "run_checks": (
        ["task_id", "command", "cwd"],
        ["agent_id", "command", "cwd", "task_id", "timeout_seconds"],
    ),
    "save_context": (
        ["project_id", "key", "content"],
        ["agent_id", "content", "key", "project_id", "tags", "task_id"],
    ),
    "search_context": (["project_id"], ["agent_id", "limit", "project_id", "query"]),
    "submit_for_review": (
        ["task_id", "agent_id", "content"],
        ["agent_id", "content", "self_assessment", "task_id"],
    ),
    "submit_plan": (["project_id", "tasks"], ["agent_id", "project_id", "tasks"]),
    "update_task": (["task_id", "agent_id"], ["agent_id", "notes", "status", "task_id"]),
    "verify_ledger": (["project_id"], ["project_id"]),
}

V04_TOOL_SCHEMA = {
    "start_probe": (["agent_id", "secret", "role"], ["agent_id", "project_id", "role", "secret"]),
    "submit_probe": (
        ["probe_id", "agent_id", "secret", "answers"],
        ["agent_id", "answers", "probe_id", "secret"],
    ),
    "get_probe": (["probe_id"], ["probe_id"]),
    "claim_next_task": (
        ["agent_id", "project_id"],
        ["agent_id", "lease_seconds", "project_id"],
    ),
    "get_routing": ([], ["agent_id", "project_id"]),
    "evaluate_tiers": ([], ["agent_id"]),
    "verify_scores": ([], []),
}

BASE_COMMIT = "c83e11596ac74faab34eafa6a3f6f7817bc971b0"
V02_MANIFEST_SHA256 = "a34042c1ebd0fbe5df8f15b26355bcf1e064b2da1a8835a744572b41217f0cff"
V03_MANIFEST_SHA256 = "30e44c1fc5a166c9f34795ac4010148881775f77cbc196862a48a8583473b4be"
# Author's sha256 of the source spec/v0.4 prose. The normative oracle is the
# tests plus probe_ref.py; SPEC.md records the locked decisions.
PUBLISHED_SPEC_SHA256 = "7cffcadd895636254896c3fefa58c4350c37215392adead2804d2322cd533b65"

STATE_KEYS = ("projects", "donors", "proposals", "artifacts", "refs", "ledgers")
ROUTING_TOP_KEYS = ("constants", "score_head", "dispatch_count", "donors")
ROUTING_DONOR_KEYS = (
    "agent_id",
    "tier",
    "tier_source",
    "calibration",
    "scores",
    "tier_score",
    "n_total",
    "pin",
    "cooldown_until",
    "next_eval",
    "next_dispatch",
)
ROUTING_SCORE_KEYS = ("n", "q", "eff", "penalty", "score")
ROUTING_CALIBRATION_KEYS = ("status", "best", "attempts")
ROUTING_PIN_KEYS = ("id", "tier", "source", "expires_at")
ROUTING_EVAL_KEYS = ("decision", "reason")
ROUTING_DISPATCH_KEYS = ("project_id", "task_id", "role", "code")
ROUTING_CONSTANT_KEYS = ("window", "k_prior", "prior", "cooldown_seconds", "promote", "demote")
SNAPSHOT_KEYS = ("tier_score", "n_total", "calibrated", "distinct_reviewers", "scores")
TIER_AUDIT_KEYS = ("agent_id", "from", "to", "reason", "tier_score", "n_total")

NEW_TABLES = (
    "role_events",
    "donor_scores",
    "probes",
    "tier_pins",
    "tier_state",
    "tier_history",
    "dispatch_log",
)
IMMUTABLE_V04 = ("role_events", "tier_history", "dispatch_log")

V03_TABLES = (
    "projects",
    "tasks",
    "task_deps",
    "context",
    "decisions",
    "submissions",
    "reviews",
    "checks",
    "discussions",
    "discussion_posts",
    "agents",
    "roster",
    "donors",
    "claim_events",
    "blobs",
    "artifacts",
    "refs",
    "ref_history",
    "ledger",
    "votes",
    "audit_log",
    "proposals",
    "proposal_electorate",
)

CSP_TEMPLATE = (
    "default-src 'none'; "
    "script-src 'nonce-{nonce}'; "
    "style-src 'nonce-{nonce}'; "
    "connect-src 'self'; img-src 'self'; base-uri 'none'; form-action 'self'"
)

GOLDEN_IMPLEMENTER_EXPECTED = ("272", "304", "3")
GOLDEN_IMPLEMENTER_ATTEMPT2 = ("149", "81", "120")
GOLDEN_REVIEWER_EXPECTED = ("2", "1,5,7", "1")
GOLDEN_REVIEWER_ATTEMPT2 = ("2,4,6", "2,4,5", "1,6")
GOLDEN_PLANNER_EXPECTED = (
    "alpha,echo,bravo,charlie,foxtrot,delta",
    "alpha,bravo,delta,echo,foxtrot,charlie",
    "alpha,bravo,charlie,delta,echo,foxtrot",
)
GOLDEN_PLANNER_ATTEMPT2 = (
    "alpha,charlie,delta,bravo,echo,foxtrot",
    "alpha,bravo,delta,foxtrot,charlie,echo",
    "alpha,bravo,charlie,delta,echo,foxtrot",
)
GOLDEN_SCORE = {
    "n": 6,
    "q": 604,
    "eff": 833,
    "raw": 649,
    "shrunk": 449,
    "penalty": 70,
    "score": 379,
}

_TOKEN = re.compile(r"\w+|[^\w\s]", re.UNICODE)
_HEX64 = re.compile(r"\b[0-9a-f]{64}\b")


def count_tokens(text: str) -> int:
    if not isinstance(text, str):
        raise TypeError("count_tokens() requires str")
    return len(_TOKEN.findall(text))


def canonical_json(body: dict) -> str:
    return json.dumps(body, sort_keys=True, separators=(",", ":"))


def chain_hash(prev_hash: str, body: dict) -> str:
    if body.get("prev_hash") != prev_hash:
        raise ValueError("body prev_hash does not match the chain prefix")
    raw = prev_hash + canonical_json(body)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def hex64_strings(text: str) -> list[str]:
    return _HEX64.findall(text)


def words(count: int) -> str:
    """Exactly ``count`` tokenizer tokens, with no punctuation."""
    return " ".join(f"w{index}" for index in range(count))
