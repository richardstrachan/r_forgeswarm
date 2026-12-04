"""ForgeSwarm v0.5 remote donor federation.

Stdlib cryptography only. This module must not import the acceptance package.
Signature, lease, and envelope checks use ``hmac.compare_digest``.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import ipaddress
import json
import os
import re
import secrets
import sqlite3
import stat
from contextlib import asynccontextmanager
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Iterator, Optional

from pydantic import BaseModel

from .clock import domain_clock
from .limits import coded
from .models import Task
from .v3 import tier_weight

SIG_SCHEME = "FS-HMAC-SHA256-v1"
HKDF_SALT = b"forgeswarm/v0.5"
INFO_ENC = b"donor-secret-enc"
INFO_MAC = b"donor-secret-mac"
INFO_LEASE = b"lease-sign"
INFO_INVITE = b"invite-digest"
ENV_PREFIX = "fsenc1."
LEASE_PREFIX = "fsl1."
INVITE_PREFIX = "fsi1_"
GENESIS_HASH = "0" * 64
BODY_CAP = 4194304
ENROLL_BURST = 10
ENROLL_INTERVAL = 6
INVITE_TTL_DEFAULT = 86400
PIN_TTL_SECONDS = 86400
SPEC_VERSION = "0.5"

AGENT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
NONCE_RE = re.compile(r"^[0-9a-f]{32}$")
TS_RE = re.compile(r"^(0|[1-9][0-9]{0,11})$")
SIG_RE = re.compile(r"^v1=[0-9a-f]{64}$")
INVITE_RE = re.compile(r"^fsi1_[A-Za-z0-9_-]{43}$")
LEASE_RE = re.compile(r"^fsl1\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]{43}$")
CAP_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")

FS_HEADERS = ("x-fs-agent", "x-fs-timestamp", "x-fs-nonce", "x-fs-signature")
SIGNING_HEADERS = ["X-FS-Agent", "X-FS-Timestamp", "X-FS-Nonce", "X-FS-Signature"]
QUOTA_KEYS = (
    "call_cap",
    "byte_cap",
    "token_cap",
    "rate_per_min",
    "rate_burst",
    "rate_interval_s",
)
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
LEASE_ENFORCED = ("update_task", "submit_for_review", "complete_task", "run_checks")
LEASE_ISSUING = ("claim_task", "claim_next_task", "update_task", "get_lease")
PUBLIC_READ = frozenset({
    "list_projects", "list_tasks", "get_task_graph", "list_decisions",
    "get_frontier_brief", "get_briefing", "get_review_queue", "list_discussions",
    "list_workflow_templates", "get_workflow_template", "get_retrospective",
    "get_donor", "artifact_get", "artifact_list", "artifact_refs", "artifact_diff",
    "list_proposals", "get_ledger", "verify_ledger", "get_probe", "get_routing",
    "verify_scores", "get_federation", "verify_federation_log",
})
ATTRIBUTED = frozenset({
    "submit_plan", "claim_task", "update_task", "complete_task", "submit_for_review",
    "post_review", "run_checks", "save_context", "record_decision", "open_discussion",
    "post_to_discussion", "resolve_discussion", "artifact_put", "artifact_promote",
    "create_proposal", "cast_vote", "start_probe", "submit_probe", "claim_next_task",
    "search_context", "register_agent", "get_lease",
})
STEWARD_ONLY = frozenset({
    "create_invite", "list_invites", "revoke_invite", "revoke_donor", "restore_donor",
})
HUB_ADMIN = frozenset({"create_project", "register_donor"})
INVITE_AUTH = frozenset({"enroll_donor"})
CALLER_INDEPENDENT = frozenset({"evaluate_tiers"})
SECRET_TOOLS = frozenset({"cast_vote", "start_probe", "submit_probe"})
LOOPBACK_HOSTS = ("127.0.0.1", "localhost", "[::1]")

HTTP_STATUS = {
    "FEDERATION_DISABLED": 409,
    "FED_PARAM_INVALID": 400,
    "INVITE_INVALID": 403,
    "INVITE_EXPIRED": 403,
    "INVITE_EXHAUSTED": 403,
    "INVITE_REVOKED": 403,
    "SIGNATURE_REQUIRED": 401,
    "SIGNATURE_MALFORMED": 400,
    "SIGNATURE_INVALID": 401,
    "SIGNATURE_EXPIRED": 401,
    "REPLAY_DETECTED": 401,
    "AGENT_MISMATCH": 403,
    "DONOR_REVOKED": 403,
    "DONOR_QUARANTINED": 403,
    "DONOR_NOT_FEDERATED": 404,
    "LEASE_REQUIRED": 409,
    "LEASE_INVALID": 409,
    "LEASE_EXPIRED": 409,
    "LEASE_SUPERSEDED": 409,
    "LEASE_MISMATCH": 409,
    "HOST_NOT_ALLOWED": 421,
    "HTTPS_REQUIRED": 403,
    "BODY_TOO_LARGE": 413,
    "NOT_READY": 503,
    "UNAUTHORIZED": 401,
    "CSRF_ORIGIN": 403,
    "RATE_LIMITED": 429,
    "DUPLICATE": 409,
    "AGENT_UNKNOWN": 404,
}

V05_SCHEMA = """
CREATE TABLE IF NOT EXISTS federation_invites (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    token_digest TEXT NOT NULL UNIQUE,
    created_by TEXT NOT NULL DEFAULT 'steward',
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    max_uses INTEGER NOT NULL DEFAULT 1 CHECK (max_uses BETWEEN 1 AND 1000),
    uses INTEGER NOT NULL DEFAULT 0 CHECK (uses >= 0 AND uses <= max_uses),
    initial_tier TEXT NOT NULL DEFAULT 'tier0' CHECK (initial_tier IN ('tier0','tier1')),
    capabilities TEXT,
    call_cap INTEGER CHECK (call_cap IS NULL OR call_cap >= 0),
    byte_cap INTEGER CHECK (byte_cap IS NULL OR byte_cap >= 0),
    token_cap INTEGER CHECK (token_cap IS NULL OR token_cap >= 0),
    rate_per_min INTEGER CHECK (rate_per_min IS NULL OR rate_per_min >= 1),
    rate_burst INTEGER CHECK (rate_burst IS NULL OR rate_burst BETWEEN 1 AND 10000),
    rate_interval_s INTEGER CHECK (rate_interval_s IS NULL OR rate_interval_s BETWEEN 1 AND 3600),
    bound_agent_id TEXT,
    note TEXT NOT NULL DEFAULT '',
    revoked_at TEXT
);
CREATE TABLE IF NOT EXISTS federation_enrollments (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    invite_id INTEGER NOT NULL REFERENCES federation_invites(id),
    agent_id TEXT NOT NULL,
    secret_epoch INTEGER NOT NULL,
    kind TEXT NOT NULL CHECK (kind IN ('enrolled','reenrolled')),
    created_at TEXT NOT NULL,
    UNIQUE (agent_id, secret_epoch)
);
CREATE TABLE IF NOT EXISTS donor_federation (
    agent_id TEXT PRIMARY KEY,
    status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active','quarantined','revoked')),
    secret_enc TEXT NOT NULL,
    secret_epoch INTEGER NOT NULL DEFAULT 1 CHECK (secret_epoch >= 1),
    invite_id INTEGER NOT NULL,
    enrolled_at TEXT NOT NULL,
    status_changed_at TEXT NOT NULL,
    status_reason TEXT NOT NULL DEFAULT '',
    rate_burst INTEGER CHECK (rate_burst IS NULL OR rate_burst BETWEEN 1 AND 10000),
    rate_interval_s INTEGER CHECK (rate_interval_s IS NULL OR rate_interval_s BETWEEN 1 AND 3600),
    last_seen_at TEXT
);
CREATE TABLE IF NOT EXISTS federation_buckets (
    bucket_key TEXT PRIMARY KEY,
    tokens INTEGER NOT NULL CHECK (tokens >= 0),
    last_ts INTEGER NOT NULL,
    denied_streak INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS federation_nonces (
    agent_id TEXT NOT NULL,
    nonce TEXT NOT NULL,
    ts INTEGER NOT NULL,
    seen_at INTEGER NOT NULL,
    PRIMARY KEY (agent_id, nonce)
);
CREATE INDEX IF NOT EXISTS idx_federation_nonces_ts ON federation_nonces(ts);
CREATE TABLE IF NOT EXISTS federation_events (
    seq INTEGER PRIMARY KEY,
    kind TEXT NOT NULL CHECK (kind IN (
        'invite_created','invite_revoked','enrolled','reenrolled','donor_revoked',
        'donor_quarantined','donor_restored','donor_rate_set','project_federation_set',
        'replay_rejected','rate_limited','lease_rejected','agent_mismatch'
    )),
    actor TEXT NOT NULL,
    agent_id TEXT NOT NULL DEFAULT '',
    subject TEXT NOT NULL DEFAULT '',
    payload TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    created_at TEXT NOT NULL,
    entry_hash TEXT NOT NULL
);
CREATE TRIGGER IF NOT EXISTS federation_events_no_update
BEFORE UPDATE ON federation_events
BEGIN SELECT RAISE(ABORT, 'immutable'); END;
CREATE TRIGGER IF NOT EXISTS federation_events_no_delete
BEFORE DELETE ON federation_events
BEGIN SELECT RAISE(ABORT, 'immutable'); END;
"""

LEASE_TRIGGER = """
CREATE TRIGGER IF NOT EXISTS tasks_v05_lease_epoch
AFTER UPDATE OF claimed_by, status ON tasks
WHEN (OLD.claimed_by IS NOT NEW.claimed_by)
  OR (OLD.status NOT IN ('claimed','in_progress') AND NEW.status IN ('claimed','in_progress'))
  OR (OLD.status IN ('claimed','in_progress') AND NEW.status NOT IN ('claimed','in_progress'))
BEGIN
  UPDATE tasks SET lease_iteration = lease_iteration + 1, lease_jti = NULL WHERE id = NEW.id;
END;
"""

_QUOTA_OK = {
    "call_cap": lambda number: number >= 0,
    "byte_cap": lambda number: number >= 0,
    "token_cap": lambda number: number >= 0,
    "rate_per_min": lambda number: number >= 1,
    "rate_burst": lambda number: 1 <= number <= 10000,
    "rate_interval_s": lambda number: 1 <= number <= 3600,
}
_INVITE_FIELDS = {
    "expires_in_seconds",
    "max_uses",
    "initial_tier",
    "capabilities",
    "quota",
    "agent_id",
    "note",
}

_runtime: Optional["Federation"] = None
_tool_principal: Any = None


class ConfigError(Exception):
    def __init__(self, line: str) -> None:
        self.line = line
        super().__init__(line)


class FedError(Exception):
    def __init__(
        self,
        code: str,
        status: Optional[int] = None,
        retry_after: Optional[int] = None,
    ) -> None:
        self.code = code
        self.status = HTTP_STATUS.get(code, 400) if status is None else status
        self.retry_after = retry_after
        super().__init__(code)


@dataclass(frozen=True)
class FedConfig:
    mode: str
    master: Optional[bytes]
    skew: int
    rate_burst: int
    rate_interval: int
    allowed_hosts: tuple[str, ...]
    allowed_origins: tuple[str, ...]
    require_https: bool
    trust_networks: tuple[str, ...]
    hardening: bool

    @property
    def trust_proxy(self) -> bool:
        return bool(self.trust_networks)

    def mcp_security(self) -> Any:
        if not self.hardening:
            return None
        from mcp.server.transport_security import TransportSecuritySettings

        hosts: list[str] = []
        for entry in self.allowed_hosts:
            hosts.append(entry)
            if not _host_has_port(entry):
                hosts.append(entry + ":*")
        origins = [
            "http://127.0.0.1:*",
            "http://localhost:*",
            "http://[::1]:*",
            *self.allowed_origins,
        ]
        return TransportSecuritySettings(
            enable_dns_rebinding_protection=True,
            allowed_hosts=hosts,
            allowed_origins=origins,
        )


# Additive v0.5.1 counter table. Opening a live v0.5 database creates it empty.
REJECTION_SCHEMA = """
CREATE TABLE IF NOT EXISTS federation_rejections (
    code TEXT PRIMARY KEY,
    n INTEGER NOT NULL CHECK (n >= 0)
);
"""

# Tool denials recorded in /api/federation rejections alongside transport codes.
# Frozen v0.5 tests pin the key set, not the counter contents.
_TOOL_REJECTION_CODES = frozenset({
    "AGENT_MISMATCH",
    "CHECKS_DISABLED",
    "CHECKS_CWD_FORBIDDEN",
    "CHECKS_PATH_FORBIDDEN",
    "CHECKS_ARG_FORBIDDEN",
})


def counts_tool_rejection(code: str) -> bool:
    return code in _TOOL_REJECTION_CODES or code.startswith("LEASE_")


def _store_error_code(message: str) -> str:
    head, sep, _rest = message.partition(":")
    if not sep:
        return ""
    return head.strip()


def install_v05_schema(conn: sqlite3.Connection, add: Any) -> None:
    add("projects", "federation_required", "INTEGER NOT NULL DEFAULT 0")
    add("tasks", "lease_iteration", "INTEGER NOT NULL DEFAULT 0")
    add("tasks", "lease_jti", "TEXT")
    conn.executescript(V05_SCHEMA)
    conn.executescript(LEASE_TRIGGER)
    conn.executescript(REJECTION_SCHEMA)


def bind(runtime: "Federation") -> None:
    global _runtime
    _runtime = runtime


def current() -> "Federation":
    if _runtime is None:
        raise RuntimeError("federation runtime is not bound")
    return _runtime


def _principal_var():
    global _tool_principal
    if _tool_principal is None:
        import contextvars

        _tool_principal = contextvars.ContextVar("forgeswarm_tool_principal", default="@anonymous")
    return _tool_principal


def principal_now() -> str:
    return _principal_var().get()


def load_config(transport: str) -> FedConfig:
    from .tools.checks import ChecksConfigError, validate_checks_config

    try:
        validate_checks_config()
    except ChecksConfigError as exc:
        raise ConfigError(exc.line) from None
    mode = os.environ.get("FORGESWARM_FEDERATION_MODE", "off")
    if mode not in ("off", "optional", "required"):
        raise ConfigError("CONFIG_INVALID")
    if mode != "off" and transport == "stdio":
        raise ConfigError("CONFIG_INVALID")
    skew = _env_int("FORGESWARM_FED_SKEW_SECONDS", 300, 30, 900)
    burst = _env_int("FORGESWARM_FED_RATE_BURST", 60, 1, 10000)
    interval = _env_int("FORGESWARM_FED_RATE_INTERVAL_S", 1, 1, 3600)
    raw_hosts = os.environ.get("FORGESWARM_ALLOWED_HOSTS")
    raw_origins = os.environ.get("FORGESWARM_ALLOWED_ORIGINS")
    raw_https = os.environ.get("FORGESWARM_REQUIRE_HTTPS")
    raw_proxy = os.environ.get("FORGESWARM_TRUST_PROXY")
    hosts_set = _present(raw_hosts)
    origins_set = _present(raw_origins)
    https_set = _present(raw_https)
    hardening = mode != "off" or hosts_set or origins_set or https_set
    if hosts_set:
        hosts = tuple(part.strip().lower() for part in raw_hosts.split(",") if part.strip())
    elif hardening:
        hosts = LOOPBACK_HOSTS
    else:
        hosts = ()
    origins: tuple[str, ...] = ()
    if origins_set:
        origins = tuple(part.strip() for part in raw_origins.split(",") if part.strip())
        if any("*" in item for item in origins):
            raise ConfigError("CONFIG_INVALID")
    networks: tuple[str, ...] = ()
    if _present(raw_proxy):
        networks = tuple(part.strip() for part in raw_proxy.split(",") if part.strip())
        for item in networks:
            try:
                ipaddress.ip_network(item, strict=False)
            except ValueError as exc:
                raise ConfigError("CONFIG_INVALID") from exc
    master = None
    if mode != "off":
        master = _read_master()
    return FedConfig(
        mode=mode,
        master=master,
        skew=skew,
        rate_burst=burst,
        rate_interval=interval,
        allowed_hosts=hosts,
        allowed_origins=origins,
        require_https=raw_https == "1",
        trust_networks=networks,
        hardening=hardening,
    )


def _present(value: Optional[str]) -> bool:
    return value is not None and value != ""


def _env_int(name: str, default: int, low: int, high: int) -> int:
    raw = os.environ.get(name)
    if raw is None or raw == "":
        return default
    if not raw.isdigit():
        raise ConfigError("CONFIG_INVALID")
    number = int(raw)
    if number < low or number > high:
        raise ConfigError("CONFIG_INVALID")
    return number


def _read_master() -> bytes:
    path = os.environ.get("FORGESWARM_FEDERATION_KEY_FILE")
    if not path:
        raise ConfigError("FEDERATION_KEY_MISSING")
    file_path = Path(path)
    try:
        text = file_path.read_text(encoding="ascii")
    except OSError as exc:
        raise ConfigError("FEDERATION_KEY_MISSING") from exc
    if text.endswith("\n"):
        text = text[:-1]
    if len(text) != 64 or any(char not in "0123456789abcdef" for char in text):
        raise ConfigError("CONFIG_INVALID")
    if os.name == "posix":
        bits = stat.S_IMODE(file_path.stat().st_mode)
        if bits not in (0o600, 0o400):
            raise ConfigError("CONFIG_INVALID")
    return bytes.fromhex(text)


def b64u(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def b64u_dec(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def canon_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def hkdf(master: bytes, info: bytes, length: int = 32) -> bytes:
    prk = hmac.new(HKDF_SALT, master, hashlib.sha256).digest()
    out, block, index = b"", b"", 1
    while len(out) < length:
        block = hmac.new(prk, block + info + bytes([index]), hashlib.sha256).digest()
        out += block
        index += 1
    return out[:length]


def derived_keys(master: bytes) -> dict[str, bytes]:
    return {
        "enc": hkdf(master, INFO_ENC),
        "mac": hkdf(master, INFO_MAC),
        "lease": hkdf(master, INFO_LEASE),
        "invite": hkdf(master, INFO_INVITE),
    }


def invite_digest(master: bytes, token: str) -> str:
    return hmac.new(
        derived_keys(master)["invite"], token.encode("ascii"), hashlib.sha256
    ).hexdigest()


def _keystream(enc_key: bytes, nonce: bytes, size: int) -> bytes:
    out, index = b"", 0
    while len(out) < size:
        out += hmac.new(enc_key, nonce + index.to_bytes(4, "big"), hashlib.sha256).digest()
        index += 1
    return out[:size]


def _aad(agent_id: str, epoch: int) -> bytes:
    return b"donor:" + agent_id.encode("ascii") + b":" + str(epoch).encode("ascii")


def seal(master: bytes, agent_id: str, epoch: int, secret: bytes, nonce: bytes) -> str:
    material = derived_keys(master)
    cipher = bytes(left ^ right for left, right in zip(secret, _keystream(material["enc"], nonce, len(secret))))
    guard = hmac.new(
        material["mac"], b"FSENC1" + _aad(agent_id, epoch) + nonce + cipher, hashlib.sha256
    ).digest()
    return ENV_PREFIX + b64u(nonce + cipher + guard)


def open_env(master: bytes, agent_id: str, epoch: int, envelope: str) -> bytes:
    if not envelope.startswith(ENV_PREFIX):
        raise ValueError("SIGNATURE_INVALID")
    raw = b64u_dec(envelope[len(ENV_PREFIX):])
    if len(raw) < 16 + 32:
        raise ValueError("SIGNATURE_INVALID")
    nonce, cipher, guard = raw[:16], raw[16:-32], raw[-32:]
    material = derived_keys(master)
    want = hmac.new(
        material["mac"], b"FSENC1" + _aad(agent_id, epoch) + nonce + cipher, hashlib.sha256
    ).digest()
    if not hmac.compare_digest(guard, want):
        raise ValueError("SIGNATURE_INVALID")
    return bytes(left ^ right for left, right in zip(cipher, _keystream(material["enc"], nonce, len(cipher))))


def canonical(method: str, path_with_query: str, agent_id: str, ts: int, nonce: str, body: bytes) -> bytes:
    lines = [
        SIG_SCHEME,
        method.upper(),
        path_with_query,
        agent_id,
        str(ts),
        nonce,
        hashlib.sha256(body).hexdigest(),
    ]
    return "\n".join(lines).encode("ascii")


def sign(secret: bytes, method: str, path_with_query: str, agent_id: str, ts: int, nonce: str, body: bytes) -> str:
    mac = hmac.new(
        secret,
        canonical(method, path_with_query, agent_id, ts, nonce, body),
        hashlib.sha256,
    )
    return "v1=" + mac.hexdigest()


def mint_lease(master: bytes, payload: dict[str, Any]) -> str:
    head = LEASE_PREFIX + b64u(canon_json(payload).encode("ascii"))
    guard = hmac.new(derived_keys(master)["lease"], head.encode("ascii"), hashlib.sha256).digest()
    return head + "." + b64u(guard)


def verify_lease(
    master: bytes,
    token: str,
    *,
    project_id: int,
    task_id: int,
    identity: str,
    row_iteration: int,
    row_jti: Optional[str],
    now: int,
) -> str:
    if not token:
        return "LEASE_REQUIRED"
    if not isinstance(token, str) or not LEASE_RE.fullmatch(token):
        return "LEASE_INVALID"
    head, segment = token.rsplit(".", 1)
    want = b64u(hmac.new(derived_keys(master)["lease"], head.encode("ascii"), hashlib.sha256).digest())
    if not hmac.compare_digest(segment, want):
        return "LEASE_INVALID"
    try:
        payload = json.loads(b64u_dec(head[len(LEASE_PREFIX):]))
    except Exception:
        return "LEASE_INVALID"
    if not isinstance(payload, dict) or payload.get("v") != 1 or set(payload) != {"v", "p", "t", "a", "i", "exp", "jti"}:
        return "LEASE_INVALID"
    if payload["p"] != project_id or payload["t"] != task_id or payload["a"] != identity:
        return "LEASE_MISMATCH"
    if now >= payload["exp"]:
        return "LEASE_EXPIRED"
    if payload["i"] != row_iteration or payload["jti"] != row_jti:
        return "LEASE_SUPERSEDED"
    return "OK"


def bucket_step(state: Optional[tuple[int, int]], now: int, burst: int, interval: int):
    tokens, last = (burst, now) if state is None else state
    elapsed = now - last if now > last else 0
    add = elapsed // interval
    if add:
        tokens = min(burst, tokens + add)
        last = last + add * interval
    if tokens == burst:
        last = now
    if tokens >= 1:
        return True, 0, (tokens - 1, last)
    return False, interval - (now - last), (tokens, last)


def hub_stamp() -> tuple[str, int]:
    text = domain_clock.now()
    return text, int(datetime.fromisoformat(text).timestamp())


def stamp_unix(text: str) -> int:
    return int(datetime.fromisoformat(text).timestamp())


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _host_has_port(entry: str) -> bool:
    if entry.startswith("["):
        return "]:" in entry
    return ":" in entry


def _numeric_port(port: str) -> bool:
    if not port.isdigit():
        return False
    number = int(port)
    return 1 <= number <= 65535


def host_allowed(host_header: str, entries: tuple[str, ...]) -> bool:
    if not host_header:
        return False
    host_value = host_header.lower()
    for entry in entries:
        item = entry.lower()
        if _host_has_port(item):
            if host_value == item:
                return True
            continue
        if host_value == item:
            return True
        prefix = item + ":"
        if host_value.startswith(prefix) and _numeric_port(host_value[len(prefix):]):
            return True
    return False


def peer_trusted(peer: Optional[str], networks: tuple[str, ...]) -> bool:
    if not peer or not networks:
        return False
    try:
        address = ipaddress.ip_address(peer)
    except ValueError:
        return False
    for item in networks:
        if address in ipaddress.ip_network(item, strict=False):
            return True
    return False


class AsyncRWLock:
    """Writer-preferring lock so revocation waits out in-flight donor calls."""

    def __init__(self) -> None:
        import anyio

        self._cond = anyio.Condition()
        self._readers = 0
        self._writer = False
        self._waiting_writers = 0

    @asynccontextmanager
    async def shared(self) -> Iterator[None]:
        async with self._cond:
            while self._writer or self._waiting_writers:
                await self._cond.wait()
            self._readers += 1
        try:
            yield
        finally:
            async with self._cond:
                self._readers -= 1
                if self._readers == 0:
                    self._cond.notify_all()

    @asynccontextmanager
    async def exclusive(self) -> Iterator[None]:
        async with self._cond:
            self._waiting_writers += 1
            while self._writer or self._readers:
                await self._cond.wait()
            self._waiting_writers -= 1
            self._writer = True
        try:
            yield
        finally:
            async with self._cond:
                self._writer = False
                self._cond.notify_all()


class Federation:
    def __init__(self, store: Any, config: FedConfig) -> None:
        self.store = store
        self.config = config
        self.rejections: dict[str, int] = {}
        self.rejections = self.rejection_snapshot()
        self._rwlock: Optional[AsyncRWLock] = None
        self._fail_ready = False
        self._gate_installed = False

    def _lock(self) -> AsyncRWLock:
        if self._rwlock is None:
            self._rwlock = AsyncRWLock()
        return self._rwlock

    def note_rejection(self, code: str) -> None:
        """Count a rejection and persist it so a hub restart keeps the total."""
        if not code:
            return
        try:
            with self.store._immediate():
                self.store._conn.execute(
                    "INSERT INTO federation_rejections (code, n) VALUES (?, 1)"
                    " ON CONFLICT(code) DO UPDATE SET n = n + 1",
                    (code,),
                )
        except sqlite3.Error:
            self.rejections[code] = self.rejections.get(code, 0) + 1
            return
        self.rejections = self.rejection_snapshot()

    def rejection_snapshot(self) -> dict[str, int]:
        try:
            rows = self.store._conn.execute(
                "SELECT code, n FROM federation_rejections"
            ).fetchall()
        except sqlite3.Error:
            return dict(self.rejections)
        return {str(row["code"]): int(row["n"]) for row in rows}

    def checkpoint(self) -> None:
        try:
            self.store._conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        except sqlite3.Error:
            return

    def authenticate(self, method: str, target: str, headers: dict[str, str], body: bytes):
        has_authorization = bool(headers.get("authorization"))
        has_fs = any(name in headers for name in FS_HEADERS)
        if has_authorization and has_fs:
            return FedError("SIGNATURE_MALFORMED")
        if has_authorization:
            from .steering import bearer_matches, expected_token

            if bearer_matches(headers.get("authorization"), expected_token()):
                return "@steward"
            return FedError("UNAUTHORIZED")
        if not has_fs:
            if self.config.mode == "required":
                return FedError("SIGNATURE_REQUIRED")
            return "@anonymous"
        if any(name not in headers for name in FS_HEADERS):
            return FedError("SIGNATURE_MALFORMED")
        agent = headers["x-fs-agent"]
        ts_text = headers["x-fs-timestamp"]
        nonce = headers["x-fs-nonce"]
        presented = headers["x-fs-signature"]
        if (
            not AGENT_RE.fullmatch(agent)
            or not TS_RE.fullmatch(ts_text)
            or not NONCE_RE.fullmatch(nonce)
            or not SIG_RE.fullmatch(presented)
        ):
            return FedError("SIGNATURE_MALFORMED")
        now_text, now = hub_stamp()
        ts = int(ts_text)
        if abs(now - ts) > self.config.skew:
            return FedError("SIGNATURE_EXPIRED")
        # A fresh immediate transaction sees envelope edits committed by another connection.
        with self.store._immediate():
            row = self.store._conn.execute(
                "SELECT * FROM donor_federation WHERE agent_id=?", (agent,)
            ).fetchone()
        if row is None or self.config.master is None:
            return FedError("SIGNATURE_INVALID")
        try:
            secret = open_env(self.config.master, agent, int(row["secret_epoch"]), row["secret_enc"])
        except Exception:
            return FedError("SIGNATURE_INVALID")
        want = sign(secret, method, target, agent, ts, nonce, body)
        if not hmac.compare_digest(presented, want):
            return FedError("SIGNATURE_INVALID")
        if row["status"] == "revoked":
            return FedError("DONOR_REVOKED")
        failure = self._consume_nonce(agent, nonce, ts, now, now_text, row)
        if failure is not None:
            return failure
        return agent

    def _consume_nonce(self, agent: str, nonce: str, ts: int, now: int, now_text: str, row: Any):
        failure: Optional[FedError] = None
        with self.store._immediate():
            cutoff = now - 2 * self.config.skew
            self.store._conn.execute("DELETE FROM federation_nonces WHERE ts < ?", (cutoff,))
            try:
                self.store._conn.execute(
                    "INSERT INTO federation_nonces (agent_id, nonce, ts, seen_at) VALUES (?, ?, ?, ?)",
                    (agent, nonce, ts, now),
                )
            except sqlite3.IntegrityError:
                self._append_event_locked(
                    "replay_rejected",
                    agent,
                    agent,
                    nonce[:8],
                    {"nonce_prefix": nonce[:8]},
                    now_text,
                )
                failure = FedError("REPLAY_DETECTED")
            else:
                burst = row["rate_burst"] if row["rate_burst"] is not None else self.config.rate_burst
                interval = (
                    row["rate_interval_s"]
                    if row["rate_interval_s"] is not None
                    else self.config.rate_interval
                )
                allowed, retry = self._bucket_locked(
                    f"donor:{agent}", int(burst), int(interval), now, now_text, agent, agent, agent, True
                )
                if not allowed:
                    failure = FedError("RATE_LIMITED", retry_after=retry)
                else:
                    self.store._conn.execute(
                        "UPDATE donor_federation SET last_seen_at=? WHERE agent_id=?",
                        (now_text, agent),
                    )
        return failure

    def _bucket_locked(
        self,
        key: str,
        burst: int,
        interval: int,
        now: int,
        now_text: str,
        actor: str,
        agent_id: str,
        subject: str,
        persist_allow: bool,
    ) -> tuple[bool, int]:
        row = self.store._conn.execute(
            "SELECT tokens, last_ts, denied_streak FROM federation_buckets WHERE bucket_key=?",
            (key,),
        ).fetchone()
        state = None if row is None else (int(row["tokens"]), int(row["last_ts"]))
        streak = 0 if row is None else int(row["denied_streak"])
        allowed, retry, new_state = bucket_step(state, now, burst, interval)
        if allowed and not persist_allow:
            return True, 0
        if allowed:
            self._save_bucket(key, new_state[0], new_state[1], 0)
            return True, 0
        new_streak = streak + 1
        self._save_bucket(key, new_state[0], new_state[1], new_streak)
        if new_streak == 1:
            self._append_event_locked(
                "rate_limited", actor, agent_id, subject, {"retry_after": int(retry)}, now_text
            )
        return False, int(retry)

    def _save_bucket(self, key: str, tokens: int, last: int, streak: int) -> None:
        self.store._conn.execute(
            "INSERT INTO federation_buckets (bucket_key, tokens, last_ts, denied_streak)"
            " VALUES (?, ?, ?, ?)"
            " ON CONFLICT(bucket_key) DO UPDATE SET tokens=excluded.tokens,"
            " last_ts=excluded.last_ts, denied_streak=excluded.denied_streak",
            (key, tokens, last, streak),
        )

    def _append_event_locked(
        self,
        kind: str,
        actor: str,
        agent_id: str,
        subject: str,
        payload: dict[str, Any],
        now_text: str,
    ) -> None:
        conn = self.store._conn
        current = conn.execute("SELECT COALESCE(MAX(seq), 0) AS n FROM federation_events").fetchone()
        seq = int(current["n"]) + 1
        prev_row = conn.execute(
            "SELECT entry_hash FROM federation_events WHERE seq=?", (seq - 1,)
        ).fetchone()
        prev = prev_row["entry_hash"] if prev_row else GENESIS_HASH
        payload_text = canon_json(payload)
        row = {
            "seq": seq,
            "kind": kind,
            "actor": actor,
            "agent_id": agent_id,
            "subject": subject,
            "payload": payload_text,
            "prev_hash": prev,
            "created_at": now_text,
        }
        digest = entry_hash(prev, row)
        conn.execute(
            "INSERT INTO federation_events (seq, kind, actor, agent_id, subject, payload,"
            " prev_hash, created_at, entry_hash) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                seq, kind, actor, agent_id, subject, payload_text, prev, now_text, digest,
            ),
        )

    def _event(self, kind: str, actor: str, agent_id: str, subject: str, payload: dict[str, Any]) -> None:
        now_text, _now = hub_stamp()
        with self.store._immediate():
            self._append_event_locked(kind, actor, agent_id, subject, payload, now_text)

    # ---------------------------------------------------------------- invites

    def create_invite(self, body: dict[str, Any]) -> dict[str, Any]:
        self._ensure_on()
        fields = self._parse_invite(body)
        if self.config.master is None:
            raise FedError("FEDERATION_DISABLED")
        raw = secrets.token_bytes(32)
        token = INVITE_PREFIX + b64u(raw)
        digest = invite_digest(self.config.master, token)
        now_text, now = hub_stamp()
        expires_at = (
            datetime.fromisoformat(now_text) + timedelta(seconds=fields["expires_in_seconds"])
        ).isoformat(timespec="seconds")
        caps_json = None if fields["capabilities"] is None else json.dumps(fields["capabilities"])
        with self.store._immediate():
            cur = self.store._conn.execute(
                "INSERT INTO federation_invites (token_digest, created_by, created_at, expires_at,"
                " max_uses, initial_tier, capabilities, call_cap, byte_cap, token_cap, rate_per_min,"
                " rate_burst, rate_interval_s, bound_agent_id, note)"
                " VALUES (?, 'steward', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    digest, now_text, expires_at, fields["max_uses"], fields["initial_tier"],
                    caps_json, fields["call_cap"], fields["byte_cap"], fields["token_cap"],
                    fields["rate_per_min"], fields["rate_burst"], fields["rate_interval_s"],
                    fields["agent_id"], fields["note"],
                ),
            )
            invite_id = int(cur.lastrowid)
            self._append_event_locked(
                "invite_created",
                "steward",
                fields["agent_id"] or "",
                str(invite_id),
                {
                    "invite_id": invite_id,
                    "expires_at": expires_at,
                    "max_uses": fields["max_uses"],
                    "initial_tier": fields["initial_tier"],
                    "bound_agent_id": fields["agent_id"],
                },
                now_text,
            )
        row = self._invite_row(invite_id)
        return {"ok": True, "invite": self._invite_public(row, now), "invite_token": token}

    def list_invites(self, include_inactive: bool = False) -> dict[str, Any]:
        self._ensure_on()
        _now_text, now = hub_stamp()
        rows = self.store._conn.execute(
            "SELECT * FROM federation_invites ORDER BY id"
        ).fetchall()
        invites = []
        for row in rows:
            public = self._invite_public(row, now)
            if include_inactive or public["status"] == "active":
                invites.append(public)
        return {"ok": True, "invites": invites}

    def revoke_invite(self, invite_id: int, reason: str = "") -> dict[str, Any]:
        self._ensure_on()
        if not _is_int(invite_id):
            raise FedError("FED_PARAM_INVALID")
        if not isinstance(reason, str):
            raise FedError("FED_PARAM_INVALID")
        now_text, now = hub_stamp()
        with self.store._immediate():
            row = self._invite_row(invite_id)
            if row is None:
                raise FedError("INVITE_INVALID", status=404)
            if row["revoked_at"] is None:
                self.store._conn.execute(
                    "UPDATE federation_invites SET revoked_at=? WHERE id=? AND revoked_at IS NULL",
                    (now_text, invite_id),
                )
                self._append_event_locked(
                    "invite_revoked",
                    "steward",
                    "",
                    str(invite_id),
                    {"invite_id": invite_id, "reason": reason},
                    now_text,
                )
            row = self._invite_row(invite_id)
        return {"ok": True, "invite": self._invite_public(row, now)}

    def _parse_invite(self, body: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(body, dict) or any(key not in _INVITE_FIELDS for key in body):
            raise FedError("FED_PARAM_INVALID")
        expires = body.get("expires_in_seconds", INVITE_TTL_DEFAULT)
        max_uses = body.get("max_uses", 1)
        tier = body.get("initial_tier", "tier0")
        note = body.get("note", "")
        if not _is_int(expires) or not 1 <= expires <= 2592000:
            raise FedError("FED_PARAM_INVALID")
        if not _is_int(max_uses) or not 1 <= max_uses <= 1000:
            raise FedError("FED_PARAM_INVALID")
        if tier not in ("tier0", "tier1"):
            raise FedError("FED_PARAM_INVALID")
        if not isinstance(note, str) or len(note) > 200:
            raise FedError("FED_PARAM_INVALID")
        caps = body.get("capabilities", None)
        if caps is not None:
            caps = self._parse_caps(caps)
        agent_id = body.get("agent_id", None)
        if agent_id is not None:
            if not isinstance(agent_id, str) or not AGENT_RE.fullmatch(agent_id):
                raise FedError("FED_PARAM_INVALID")
        quota = self._parse_quota(body.get("quota", None))
        return {
            "expires_in_seconds": expires,
            "max_uses": max_uses,
            "initial_tier": tier,
            "note": note,
            "capabilities": caps,
            "agent_id": agent_id,
            **quota,
        }

    def _parse_caps(self, value: Any) -> list[str]:
        if not isinstance(value, list) or len(value) > 32:
            raise FedError("FED_PARAM_INVALID")
        cleaned: list[str] = []
        for item in value:
            if not isinstance(item, str) or not CAP_RE.fullmatch(item):
                raise FedError("FED_PARAM_INVALID")
            cleaned.append(item)
        return sorted(set(cleaned))

    def _parse_quota(self, value: Any) -> dict[str, Optional[int]]:
        quota = {key: None for key in QUOTA_KEYS}
        if value is None:
            return quota
        if not isinstance(value, dict) or any(key not in _QUOTA_OK for key in value):
            raise FedError("FED_PARAM_INVALID")
        for key, number in value.items():
            if not _is_int(number) or not _QUOTA_OK[key](number):
                raise FedError("FED_PARAM_INVALID")
            quota[key] = number
        return quota

    def _invite_row(self, invite_id: int):
        return self.store._conn.execute(
            "SELECT * FROM federation_invites WHERE id=?", (invite_id,)
        ).fetchone()

    def _invite_public(self, row: Any, now: int) -> dict[str, Any]:
        caps = json.loads(row["capabilities"]) if row["capabilities"] else None
        if row["revoked_at"]:
            status = "revoked"
        elif int(row["uses"]) >= int(row["max_uses"]):
            status = "exhausted"
        elif now >= stamp_unix(row["expires_at"]):
            status = "expired"
        else:
            status = "active"
        return {
            "id": int(row["id"]),
            "created_at": row["created_at"],
            "expires_at": row["expires_at"],
            "max_uses": int(row["max_uses"]),
            "uses": int(row["uses"]),
            "remaining": int(row["max_uses"]) - int(row["uses"]),
            "initial_tier": row["initial_tier"],
            "capabilities": caps,
            "quota": {key: row[key] for key in QUOTA_KEYS},
            "agent_id": row["bound_agent_id"],
            "note": row["note"],
            "revoked_at": row["revoked_at"],
            "status": status,
        }

    # --------------------------------------------------------------- enroll

    def enroll(self, body: dict[str, Any]) -> dict[str, Any]:
        if self.config.mode == "off":
            raise FedError("FEDERATION_DISABLED")
        allowed, retry = self._enroll_capacity()
        if not allowed:
            raise FedError("RATE_LIMITED", retry_after=retry)
        try:
            return self._enroll_inner(body)
        except FedError:
            self._enroll_debit()
            raise

    def _enroll_capacity(self) -> tuple[bool, int]:
        now_text, now = hub_stamp()
        with self.store._immediate():
            return self._bucket_locked(
                "enroll", ENROLL_BURST, ENROLL_INTERVAL, now, now_text, "", "", "enroll", False
            )

    def _enroll_debit(self) -> None:
        now_text, now = hub_stamp()
        with self.store._immediate():
            self._bucket_locked(
                "enroll", ENROLL_BURST, ENROLL_INTERVAL, now, now_text, "", "", "enroll", True
            )

    def _enroll_inner(self, body: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(body, dict):
            raise FedError("FED_PARAM_INVALID")
        allowed_keys = {"invite_token", "agent_id", "capabilities"}
        if any(key not in allowed_keys for key in body):
            raise FedError("FED_PARAM_INVALID")
        agent_id = body.get("agent_id")
        if not isinstance(agent_id, str) or not AGENT_RE.fullmatch(agent_id):
            raise FedError("FED_PARAM_INVALID")
        requested = body.get("capabilities", None)
        if requested is not None:
            requested = self._parse_caps(requested)
        token = body.get("invite_token")
        if not isinstance(token, str) or not INVITE_RE.fullmatch(token):
            raise FedError("INVITE_INVALID")
        if self.config.master is None:
            raise FedError("FEDERATION_DISABLED")
        digest = invite_digest(self.config.master, token)
        now_text, now = hub_stamp()
        with self.store._immediate():
            row = self.store._conn.execute(
                "SELECT * FROM federation_invites WHERE token_digest=?", (digest,)
            ).fetchone()
            if row is None:
                raise FedError("INVITE_INVALID")
            if row["revoked_at"]:
                raise FedError("INVITE_REVOKED")
            if int(row["uses"]) >= int(row["max_uses"]):
                raise FedError("INVITE_EXHAUSTED")
            if now >= stamp_unix(row["expires_at"]):
                raise FedError("INVITE_EXPIRED")
            bound = row["bound_agent_id"]
            if bound and bound != agent_id:
                raise FedError("INVITE_INVALID")
            exists = self._agent_exists_locked(agent_id)
            if exists and bound != agent_id:
                raise FedError("DUPLICATE")
            updated = self.store._conn.execute(
                "UPDATE federation_invites SET uses=uses+1 WHERE id=? AND uses<max_uses"
                " AND revoked_at IS NULL AND expires_at>?",
                (int(row["id"]), now_text),
            )
            if updated.rowcount != 1:
                raise FedError("INVITE_EXHAUSTED")
            return self._enroll_apply_locked(row, agent_id, requested, exists, now_text)

    def _agent_exists_locked(self, agent_id: str) -> bool:
        donor = self.store._conn.execute(
            "SELECT 1 FROM donors WHERE agent_id=?", (agent_id,)
        ).fetchone()
        if donor is not None:
            return True
        fed = self.store._conn.execute(
            "SELECT 1 FROM donor_federation WHERE agent_id=?", (agent_id,)
        ).fetchone()
        return fed is not None

    def _enroll_apply_locked(self, invite: Any, agent_id: str, requested: Optional[list[str]], exists: bool, now_text: str) -> dict[str, Any]:
        if invite["capabilities"]:
            invite_caps = json.loads(invite["capabilities"])
        else:
            invite_caps = None
        if invite_caps is None:
            caps = list(requested or [])
        elif requested is None:
            caps = list(invite_caps)
        else:
            allowed = set(invite_caps)
            caps = sorted({item for item in requested if item in allowed})
        caps = sorted(set(caps))
        secret = secrets.token_bytes(32)
        secret_hex = secret.hex()
        tier = invite["initial_tier"]
        if exists:
            current_row = self.store._conn.execute(
                "SELECT secret_epoch FROM donor_federation WHERE agent_id=?", (agent_id,)
            ).fetchone()
            epoch = int(current_row["secret_epoch"]) + 1 if current_row else 1
            kind = "reenrolled"
            envelope = seal(self.config.master, agent_id, epoch, secret, secrets.token_bytes(16))
            self.store._conn.execute(
                "UPDATE donors SET secret_sha256=?, tier=?, capabilities=?, call_cap=?,"
                " byte_cap=?, token_cap=?, rate_per_min=?, tier_source=?"
                " WHERE agent_id=?",
                (
                    hashlib.sha256(secret_hex.encode("ascii")).hexdigest(),
                    tier,
                    json.dumps(caps),
                    invite["call_cap"],
                    invite["byte_cap"],
                    invite["token_cap"],
                    invite["rate_per_min"],
                    "steward" if tier == "tier1" else "default",
                    agent_id,
                ),
            )
            if current_row is None:
                self.store._conn.execute(
                    "INSERT INTO donor_federation (agent_id, status, secret_enc, secret_epoch,"
                    " invite_id, enrolled_at, status_changed_at, status_reason, rate_burst,"
                    " rate_interval_s) VALUES (?, 'active', ?, ?, ?, ?, ?, '', ?, ?)",
                    (
                        agent_id, envelope, epoch, int(invite["id"]), now_text, now_text,
                        invite["rate_burst"], invite["rate_interval_s"],
                    ),
                )
            else:
                self.store._conn.execute(
                    "UPDATE donor_federation SET status='active', secret_enc=?, secret_epoch=?,"
                    " invite_id=?, status_changed_at=?, status_reason='', rate_burst=?, rate_interval_s=?"
                    " WHERE agent_id=?",
                    (
                        envelope, epoch, int(invite["id"]), now_text,
                        invite["rate_burst"], invite["rate_interval_s"], agent_id,
                    ),
                )
            self.store._conn.execute(
                "DELETE FROM federation_nonces WHERE agent_id=?", (agent_id,)
            )
        else:
            epoch = 1
            kind = "enrolled"
            envelope = seal(self.config.master, agent_id, epoch, secret, secrets.token_bytes(16))
            roster = self.store._conn.execute("INSERT INTO roster DEFAULT VALUES")
            self.store._conn.execute(
                "INSERT INTO donors (agent_id, roster_id, secret_sha256, tier, capabilities,"
                " call_cap, byte_cap, token_cap, rate_per_min, created_at, tier_source)"
                " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    agent_id,
                    roster.lastrowid,
                    hashlib.sha256(secret_hex.encode("ascii")).hexdigest(),
                    tier,
                    json.dumps(caps),
                    invite["call_cap"],
                    invite["byte_cap"],
                    invite["token_cap"],
                    invite["rate_per_min"],
                    now_text,
                    "steward" if tier == "tier1" else "default",
                ),
            )
            self.store._conn.execute(
                "INSERT OR IGNORE INTO agents (id, role, capabilities, last_seen) VALUES (?, 'any', ?, ?)",
                (agent_id, ",".join(caps), now_text),
            )
            self.store._conn.execute(
                "INSERT INTO donor_federation (agent_id, status, secret_enc, secret_epoch,"
                " invite_id, enrolled_at, status_changed_at, status_reason, rate_burst, rate_interval_s)"
                " VALUES (?, 'active', ?, 1, ?, ?, ?, '', ?, ?)",
                (
                    agent_id, envelope, int(invite["id"]), now_text, now_text,
                    invite["rate_burst"], invite["rate_interval_s"],
                ),
            )
        if tier == "tier1":
            self._pin_invite_tier(agent_id, int(invite["id"]), now_text)
        self.store._conn.execute(
            "INSERT INTO federation_enrollments (invite_id, agent_id, secret_epoch, kind, created_at)"
            " VALUES (?, ?, ?, ?, ?)",
            (int(invite["id"]), agent_id, epoch, kind, now_text),
        )
        self._append_event_locked(
            kind,
            agent_id,
            agent_id,
            str(invite["id"]),
            {
                "agent_id": agent_id,
                "invite_id": int(invite["id"]),
                "secret_epoch": epoch,
                "tier": tier,
            },
            now_text,
        )
        return {
            "ok": True,
            "agent_id": agent_id,
            "tier": tier,
            "weight": tier_weight(tier),
            "capabilities": caps,
            "secret_epoch": epoch,
            "donor_secret": secret_hex,
            "signing": {
                "scheme": SIG_SCHEME,
                "skew_seconds": self.config.skew,
                "headers": list(SIGNING_HEADERS),
            },
            "hub_time": stamp_unix(now_text),
        }

    def _pin_invite_tier(self, agent_id: str, invite_id: int, now_text: str) -> None:
        from .v4 import add_seconds
        from .v4ops import _history_locked, _release_pin_row

        open_pins = self.store._conn.execute(
            "SELECT id FROM tier_pins WHERE agent_id=? AND released_at IS NULL",
            (agent_id,),
        ).fetchall()
        for pin in open_pins:
            _release_pin_row(self.store, int(pin["id"]), now_text)
        expires = add_seconds(now_text, PIN_TTL_SECONDS)
        self.store._conn.execute(
            "INSERT INTO tier_pins (agent_id, tier, source, source_ref, expires_at,"
            " released_at, created_at) VALUES (?, 'tier1', 'steward', ?, ?, NULL, ?)",
            (agent_id, f"invite:{invite_id}", expires, now_text),
        )
        _history_locked(self.store, agent_id, "tier0", "tier1", "steward", "invite_set")

    # ------------------------------------------------------------- donors

    async def revoke_donor(self, agent_id: str, mode: str = "revoke", reason: str = "") -> dict[str, Any]:
        self._ensure_on()
        self._check_donor_args(agent_id, reason)
        if mode not in ("revoke", "quarantine"):
            raise FedError("FED_PARAM_INVALID")
        async with self._lock().exclusive():
            return self._revoke_sync(agent_id, mode, reason)

    def _revoke_sync(self, agent_id: str, mode: str, reason: str) -> dict[str, Any]:
        now_text, _now = hub_stamp()
        status = "revoked" if mode == "revoke" else "quarantined"
        kind = "donor_revoked" if mode == "revoke" else "donor_quarantined"
        with self.store._immediate():
            self._require_federated_locked(agent_id)
            fed = self.store._conn.execute(
                "SELECT status FROM donor_federation WHERE agent_id=?", (agent_id,)
            ).fetchone()
            if fed["status"] == "revoked":
                raise FedError("DONOR_REVOKED", status=409)
            tasks = [
                int(row["id"])
                for row in self.store._conn.execute(
                    "SELECT id FROM tasks WHERE claimed_by=? AND status IN ('claimed','in_progress')"
                    " ORDER BY id",
                    (agent_id,),
                )
            ]
            probes = [
                int(row["id"])
                for row in self.store._conn.execute(
                    "SELECT id FROM probes WHERE agent_id=? AND status='open' ORDER BY id",
                    (agent_id,),
                )
            ]
            if tasks:
                self.store._conn.execute(
                    "UPDATE tasks SET status='open', claimed_by=NULL, lease_expires_at=NULL"
                    " WHERE claimed_by=? AND status IN ('claimed','in_progress')",
                    (agent_id,),
                )
            if probes:
                self.store._conn.execute(
                    "UPDATE probes SET status='expired', closed_at=? WHERE agent_id=? AND status='open'",
                    (now_text, agent_id),
                )
            self.store._conn.execute(
                "UPDATE donor_federation SET status=?, status_changed_at=?, status_reason=?"
                " WHERE agent_id=?",
                (status, now_text, reason, agent_id),
            )
            self._append_event_locked(
                kind,
                "steward",
                agent_id,
                agent_id,
                {
                    "agent_id": agent_id,
                    "reason": reason,
                    "released_tasks": tasks,
                    "expired_probes": probes,
                },
                now_text,
            )
        return {
            "ok": True,
            "agent_id": agent_id,
            "status": status,
            "released_tasks": tasks,
            "expired_probes": probes,
        }

    async def restore_donor(self, agent_id: str, reason: str = "") -> dict[str, Any]:
        self._ensure_on()
        self._check_donor_args(agent_id, reason)
        async with self._lock().exclusive():
            now_text, _now = hub_stamp()
            with self.store._immediate():
                self._require_federated_locked(agent_id)
                fed = self.store._conn.execute(
                    "SELECT status FROM donor_federation WHERE agent_id=?", (agent_id,)
                ).fetchone()
                if fed["status"] == "revoked":
                    raise FedError("DONOR_REVOKED", status=409)
                if fed["status"] != "active":
                    self.store._conn.execute(
                        "UPDATE donor_federation SET status='active', status_changed_at=?,"
                        " status_reason=? WHERE agent_id=?",
                        (now_text, reason, agent_id),
                    )
                    self._append_event_locked(
                        "donor_restored",
                        "steward",
                        agent_id,
                        agent_id,
                        {"agent_id": agent_id, "reason": reason},
                        now_text,
                    )
            return {"ok": True, "agent_id": agent_id, "status": "active"}

    def set_donor_rate(self, agent_id: str, burst: Any, interval: Any) -> dict[str, Any]:
        self._ensure_on()
        if not isinstance(agent_id, str):
            raise FedError("FED_PARAM_INVALID")
        with self.store._immediate():
            self._require_federated_locked(agent_id)
        if not AGENT_RE.fullmatch(agent_id):
            raise FedError("FED_PARAM_INVALID")
        if burst is not None and (not _is_int(burst) or not 1 <= burst <= 10000):
            raise FedError("FED_PARAM_INVALID")
        if interval is not None and (not _is_int(interval) or not 1 <= interval <= 3600):
            raise FedError("FED_PARAM_INVALID")
        now_text, _now = hub_stamp()
        with self.store._immediate():
            self._require_federated_locked(agent_id)
            self.store._conn.execute(
                "UPDATE donor_federation SET rate_burst=?, rate_interval_s=? WHERE agent_id=?",
                (burst, interval, agent_id),
            )
            self._append_event_locked(
                "donor_rate_set",
                "steward",
                agent_id,
                agent_id,
                {"agent_id": agent_id, "rate_burst": burst, "rate_interval_s": interval},
                now_text,
            )
        return {"ok": True, "agent_id": agent_id, "rate_burst": burst, "rate_interval_s": interval}

    def set_project_federation(self, project_id: Any, required: Any) -> dict[str, Any]:
        self._ensure_on()
        if not _is_int(project_id) or required not in (0, 1):
            raise FedError("FED_PARAM_INVALID")
        now_text, _now = hub_stamp()
        with self.store._immediate():
            row = self.store._conn.execute(
                "SELECT id FROM projects WHERE id=?", (project_id,)
            ).fetchone()
            if row is None:
                raise FedError("FED_PARAM_INVALID")
            self.store._conn.execute(
                "UPDATE projects SET federation_required=? WHERE id=?",
                (required, project_id),
            )
            self._append_event_locked(
                "project_federation_set",
                "steward",
                "",
                str(project_id),
                {"project_id": project_id, "federation_required": required},
                now_text,
            )
        return {"ok": True, "project_id": project_id, "federation_required": required}

    def _check_donor_args(self, agent_id: str, reason: str) -> None:
        if not isinstance(agent_id, str) or not isinstance(reason, str) or len(reason) > 200:
            raise FedError("FED_PARAM_INVALID")

    def _require_federated_locked(self, agent_id: str) -> None:
        donor = self.store._conn.execute(
            "SELECT 1 FROM donors WHERE agent_id=?", (agent_id,)
        ).fetchone()
        if donor is None:
            raise FedError("AGENT_UNKNOWN", status=404)
        fed = self.store._conn.execute(
            "SELECT 1 FROM donor_federation WHERE agent_id=?", (agent_id,)
        ).fetchone()
        if fed is None:
            raise FedError("DONOR_NOT_FEDERATED", status=404)

    def _ensure_on(self) -> None:
        if self.config.mode == "off":
            raise FedError("FEDERATION_DISABLED")

    # ----------------------------------------------------------------- state

    def public_state(self) -> dict[str, Any]:
        conn = self.store._conn
        counts = {"active": 0, "quarantined": 0, "revoked": 0}
        try:
            for row in conn.execute(
                "SELECT status, COUNT(*) AS n FROM donor_federation GROUP BY status"
            ):
                if row["status"] in counts:
                    counts[row["status"]] = int(row["n"])
            _text, now = hub_stamp()
            active_invites = 0
            for row in conn.execute("SELECT * FROM federation_invites"):
                if self._invite_public(row, now)["status"] == "active":
                    active_invites += 1
            projects = [
                int(row["id"])
                for row in conn.execute(
                    "SELECT id FROM projects WHERE federation_required=1 ORDER BY id"
                )
            ]
            count = int(conn.execute("SELECT COUNT(*) AS n FROM federation_events").fetchone()["n"])
            head_row = conn.execute(
                "SELECT entry_hash FROM federation_events ORDER BY seq DESC LIMIT 1"
            ).fetchone()
        except sqlite3.OperationalError:
            active_invites = 0
            projects = []
            count = 0
            head_row = None
        head = head_row["entry_hash"] if head_row else GENESIS_HASH
        return {
            "ok": True,
            "mode": self.config.mode,
            "version": SPEC_VERSION,
            "ready": True,
            "signing_scheme": SIG_SCHEME,
            "lease_scheme": "fsl1",
            "skew_seconds": self.config.skew,
            "nonce_retention_seconds": 2 * self.config.skew,
            "require_https": self.config.require_https,
            "trust_proxy": self.config.trust_proxy,
            "donors": counts,
            "invites": {"active": active_invites},
            "federated_projects": projects,
            "events": {"count": count, "head": head},
            "rejections": self.rejection_snapshot(),
        }

    def readiness(self) -> dict[str, Any]:
        if self._fail_ready:
            raise FedError("NOT_READY", status=503)
        try:
            self.store._conn.execute("SELECT 1").fetchone()
        except sqlite3.Error as exc:
            raise FedError("NOT_READY", status=503) from exc
        label = "off" if self.config.mode == "off" else "ready"
        return {"ok": True, "db": True, "federation": label}

    def set_fail_ready(self, fail: bool) -> dict[str, Any]:
        if not isinstance(fail, bool):
            raise FedError("FED_PARAM_INVALID")
        self._fail_ready = fail
        return {"ok": True, "fail": fail}

    def list_events(self, after_seq: int, limit: int) -> dict[str, Any]:
        self._ensure_on()
        if not _is_int(after_seq) or after_seq < 0 or not _is_int(limit) or not 1 <= limit <= 500:
            raise FedError("FED_PARAM_INVALID")
        rows = self.store._conn.execute(
            "SELECT * FROM federation_events WHERE seq>? ORDER BY seq LIMIT ?",
            (after_seq, limit),
        ).fetchall()
        head_row = self.store._conn.execute(
            "SELECT entry_hash FROM federation_events ORDER BY seq DESC LIMIT 1"
        ).fetchone()
        entries = [
            {
                "seq": int(row["seq"]),
                "kind": row["kind"],
                "actor": row["actor"],
                "agent_id": row["agent_id"],
                "subject": row["subject"],
                "payload": row["payload"],
                "prev_hash": row["prev_hash"],
                "created_at": row["created_at"],
                "entry_hash": row["entry_hash"],
            }
            for row in rows
        ]
        return {
            "ok": True,
            "entries": entries,
            "head": head_row["entry_hash"] if head_row else GENESIS_HASH,
        }

    def verify_log(self) -> dict[str, Any]:
        rows = self.store._conn.execute(
            "SELECT * FROM federation_events ORDER BY seq"
        ).fetchall()
        prev = GENESIS_HASH
        first_bad = None
        for row in rows:
            body = {field: row[field] for field in FED_HASH_FIELDS}
            body["seq"] = int(body["seq"])
            computed = entry_hash(prev, body)
            stored = row["entry_hash"]
            chained = row["prev_hash"] == prev
            try:
                intact = hmac.compare_digest(computed, stored)
            except Exception:
                intact = False
            if not chained or not intact:
                first_bad = int(row["seq"])
                break
            prev = row["entry_hash"]
        head = prev if rows else GENESIS_HASH
        if first_bad is None and rows:
            head = rows[-1]["entry_hash"]
        return {
            "ok": True,
            "valid": first_bad is None,
            "count": len(rows),
            "head": head,
            "first_bad_seq": first_bad,
        }

    # ----------------------------------------------------------------- tools

    def install_gate(self, mcp: Any) -> None:
        if self._gate_installed:
            return
        self._gate_installed = True
        from pydantic import create_model

        for tool in list(mcp._tool_manager.list_tools()):
            original = tool.fn
            name = tool.name
            was_async = tool.is_async
            runtime = self

            async def wrapped(
                _original=original,
                _name=name,
                _async=was_async,
                **kwargs: Any,
            ) -> Any:
                return await runtime.invoke_tool(_name, _original, kwargs, _async)

            wrapped.__name__ = name
            wrapped.__doc__ = original.__doc__
            tool.fn = wrapped
            tool.is_async = True
            # Injected for every mode so run_checks can see a steward bearer
            # without adding a schema property. The kwarg is not part of the
            # input model, so the pinned tool schemas stay unchanged.
            tool.context_kwarg = "_fs_ctx"
            if self.config.mode != "off":
                if name in LEASE_ENFORCED:
                    base = tool.fn_metadata.arg_model
                    tool.fn_metadata.arg_model = create_model(
                        base.__name__ + "Lease",
                        __base__=base,
                        lease_token=(str, ""),
                    )
                    tool.parameters = tool.fn_metadata.arg_model.model_json_schema(by_alias=True)
                if name in ("claim_task", "update_task"):
                    tool.fn_metadata.output_model = TaskWithLease
                    tool.fn_metadata.output_schema = TaskWithLease.model_json_schema()
                    tool.__dict__.pop("output_schema", None)
                if name == "submit_for_review":
                    tool.fn_metadata.output_model = None
                    tool.fn_metadata.output_schema = None
                    tool.fn_metadata.wrap_output = False
                    tool.__dict__.pop("output_schema", None)
                if name == "register_agent":
                    base = tool.fn_metadata.arg_model
                    tool.fn_metadata.arg_model = create_model(
                        base.__name__ + "Caps",
                        __base__=base,
                        capabilities=(Any, ""),
                    )
                    tool.parameters = tool.fn_metadata.arg_model.model_json_schema(by_alias=True)

    async def invoke_tool(self, name: str, original: Any, kwargs: dict[str, Any], was_async: bool) -> Any:
        from .store import StoreError

        ctx = kwargs.pop("_fs_ctx", None)
        lease_token = kwargs.pop("lease_token", "")
        caps = kwargs.get("capabilities")
        if name == "register_agent" and isinstance(caps, list):
            kwargs["capabilities"] = ",".join(str(item) for item in caps)
        try:
            if self.config.mode == "off":
                self._fail_closed(name, kwargs)
                principal = self._authenticated_principal(ctx)
                marker = _principal_var().set(principal)
                try:
                    return await self._call(original, kwargs, was_async)
                finally:
                    _principal_var().reset(marker)
            principal = self._authenticated_principal(ctx)
            raw_agent = kwargs.get("agent_id", None)
            self._screen(name, principal)
            donor = principal not in ("@steward", "@anonymous")
            if donor and (name in ATTRIBUTED or name in CALLER_INDEPENDENT):
                async with self._lock().shared():
                    self._recheck_status(principal, name)
                    self._bind_agent(name, kwargs, principal)
                    return await self._execute(
                        name, original, kwargs, was_async, principal, raw_agent, lease_token
                    )
            if principal == "@anonymous":
                self._screen_anonymous(name, kwargs, raw_agent)
            return await self._execute(
                name, original, kwargs, was_async, principal, raw_agent, lease_token
            )
        except FedError as exc:
            if counts_tool_rejection(exc.code):
                self.note_rejection(exc.code)
            raise StoreError(coded(exc.code, exc.code)) from None
        except StoreError as exc:
            code = _store_error_code(str(exc))
            if counts_tool_rejection(code):
                self.note_rejection(code)
            raise

    async def _execute(
        self,
        name: str,
        original: Any,
        kwargs: dict[str, Any],
        was_async: bool,
        principal: str,
        raw_agent: Any,
        lease_token: str,
    ) -> Any:
        from .v3ops import skip_donor_secret

        marker = _principal_var().set(principal)
        try:
            lease_on = self._lease_context(name, kwargs, raw_agent)
            if lease_on and name in LEASE_ENFORCED:
                self._check_lease(name, kwargs, principal, lease_token)
            flag = None
            if name in SECRET_TOOLS and principal not in ("@steward", "@anonymous"):
                flag = skip_donor_secret.set(True)
            try:
                result = await self._call(original, kwargs, was_async)
            finally:
                if flag is not None:
                    skip_donor_secret.reset(flag)
            if self.config.mode != "off" and name in ("claim_task", "claim_next_task"):
                token = self._issue_from_result(name, result) if lease_on else None
                return self._attach_lease(name, result, token)
            if lease_on and name == "update_task":
                self._nudge_unchanged_expiry(kwargs.get("task_id"), lease_token)
                token = self._issue_from_result(name, result)
                return self._attach_lease(name, result, token)
            if self.config.mode != "off" and name == "update_task":
                return self._attach_lease(name, result, None)
            if self.config.mode != "off" and name == "submit_for_review":
                return self._review_status(result)
            return result
        finally:
            _principal_var().reset(marker)

    async def _call(self, original: Any, kwargs: dict[str, Any], was_async: bool) -> Any:
        if was_async:
            return await original(**kwargs)
        return original(**kwargs)

    def _principal(self, ctx: Any) -> str:
        if ctx is None:
            return "@anonymous"
        try:
            request = ctx.request_context.request
        except Exception:
            return "@anonymous"
        if request is None:
            return "@anonymous"
        state = request.scope.get("state") or {}
        principal = state.get("fs_principal")
        if isinstance(principal, str) and principal:
            return principal
        return "@anonymous"

    def _authenticated_principal(self, ctx: Any) -> str:
        principal = self._principal(ctx)
        if principal != "@anonymous":
            return principal
        if self._bearer_is_steward(ctx):
            return "@steward"
        return principal

    def _bearer_is_steward(self, ctx: Any) -> bool:
        request = None
        if ctx is not None:
            try:
                request = ctx.request_context.request
            except Exception:
                request = None
        if request is None:
            return False
        try:
            header = request.headers.get("authorization")
        except Exception:
            return False
        from .steering import bearer_matches, expected_token

        return bearer_matches(header, expected_token())

    def _screen(self, name: str, principal: str) -> None:
        if principal == "@steward":
            return
        if name in STEWARD_ONLY:
            raise FedError("UNAUTHORIZED")
        if name in HUB_ADMIN and principal != "@anonymous":
            raise FedError("UNAUTHORIZED")
        if name in HUB_ADMIN and self.config.mode == "required":
            raise FedError("UNAUTHORIZED")

    def _screen_anonymous(self, name: str, kwargs: dict[str, Any], raw_agent: Any) -> None:
        if name in STEWARD_ONLY:
            raise FedError("UNAUTHORIZED")
        if name in HUB_ADMIN and self.config.mode == "required":
            raise FedError("UNAUTHORIZED")
        if name in ATTRIBUTED and self._signature_required(kwargs, raw_agent):
            raise FedError("SIGNATURE_REQUIRED")

    def _recheck_status(self, principal: str, name: str) -> None:
        row = self.store._conn.execute(
            "SELECT status FROM donor_federation WHERE agent_id=?", (principal,)
        ).fetchone()
        if row is None:
            return
        if row["status"] == "revoked":
            raise FedError("DONOR_REVOKED")
        if row["status"] == "quarantined" and name in ATTRIBUTED | CALLER_INDEPENDENT:
            raise FedError("DONOR_QUARANTINED")

    def _bind_agent(self, name: str, kwargs: dict[str, Any], principal: str) -> None:
        if name not in ATTRIBUTED or "agent_id" not in kwargs:
            return
        arg = kwargs.get("agent_id")
        if arg is None or arg == "":
            kwargs["agent_id"] = principal
            return
        if not isinstance(arg, str) or arg != principal:
            claimed = arg if isinstance(arg, str) else str(arg)
            now_text, _now = hub_stamp()
            with self.store._immediate():
                self._append_event_locked(
                    "agent_mismatch",
                    principal,
                    principal,
                    name,
                    {"claimed": claimed[:64], "tool": name},
                    now_text,
                )
            raise FedError("AGENT_MISMATCH")

    def _signature_required(self, kwargs: dict[str, Any], raw_agent: Any) -> bool:
        return self._project_is_federated(self._project_of(kwargs)) or self._agent_federated(raw_agent)

    def _lease_context(self, name: str, kwargs: dict[str, Any], raw_agent: Any) -> bool:
        if self.config.mode == "off":
            return False
        if name not in LEASE_ENFORCED and name not in ("claim_task", "claim_next_task", "get_lease"):
            return False
        return self._signature_required(kwargs, raw_agent)

    def _fail_closed(self, name: str, kwargs: dict[str, Any]) -> None:
        if name in ATTRIBUTED and self._project_is_federated(self._project_of(kwargs)):
            raise FedError("FEDERATION_DISABLED")

    def _project_is_federated(self, project_id: Optional[int]) -> bool:
        if self.config.mode == "required":
            return True
        if project_id is None:
            return False
        row = self.store._conn.execute(
            "SELECT federation_required FROM projects WHERE id=?", (project_id,)
        ).fetchone()
        return row is not None and int(row["federation_required"]) == 1

    def _agent_federated(self, agent_id: Any) -> bool:
        if not isinstance(agent_id, str) or not agent_id:
            return False
        if self._donor_row(agent_id) is not None:
            return True
        # claim_task and _charge strip before they attribute the write. A padded
        # id that is not itself a federation row must still require a signature
        # when the stripped id belongs to a federated donor. _bind_agent stays
        # byte-exact, so a signed donor who sends the padded form is AGENT_MISMATCH.
        stripped = agent_id.strip()
        if stripped and stripped != agent_id:
            return self._donor_row(stripped) is not None
        return False

    def _donor_row(self, agent_id: str):
        return self.store._conn.execute(
            "SELECT 1 FROM donor_federation WHERE agent_id=?", (agent_id,)
        ).fetchone()

    def _project_of(self, kwargs: dict[str, Any]) -> Optional[int]:
        if _is_int(kwargs.get("project_id")):
            return int(kwargs["project_id"])
        conn = self.store._conn
        if _is_int(kwargs.get("task_id")):
            row = conn.execute(
                "SELECT project_id FROM tasks WHERE id=?", (kwargs["task_id"],)
            ).fetchone()
            return int(row["project_id"]) if row else None
        if _is_int(kwargs.get("submission_id")):
            row = conn.execute(
                "SELECT t.project_id AS project_id FROM submissions s"
                " JOIN tasks t ON t.id=s.task_id WHERE s.id=?",
                (kwargs["submission_id"],),
            ).fetchone()
            return int(row["project_id"]) if row else None
        if _is_int(kwargs.get("discussion_id")):
            row = conn.execute(
                "SELECT project_id FROM discussions WHERE id=?", (kwargs["discussion_id"],)
            ).fetchone()
            return int(row["project_id"]) if row else None
        if _is_int(kwargs.get("proposal_id")):
            row = conn.execute(
                "SELECT project_id FROM proposals WHERE id=?", (kwargs["proposal_id"],)
            ).fetchone()
            return int(row["project_id"]) if row else None
        return None

    def _check_lease(self, name: str, kwargs: dict[str, Any], principal: str, token: str) -> None:
        task_id = kwargs.get("task_id")
        if not _is_int(task_id):
            self._lease_event(0, "LEASE_MISMATCH", principal)
            raise FedError("LEASE_MISMATCH")
        row = self.store._conn.execute("SELECT * FROM tasks WHERE id=?", (task_id,)).fetchone()
        if row is None:
            self._lease_event(int(task_id), "LEASE_MISMATCH", principal)
            raise FedError("LEASE_MISMATCH")
        identity = row["claimed_by"] if principal == "@steward" else principal
        _text, now = hub_stamp()
        if self.config.master is None:
            raise FedError("FEDERATION_DISABLED")
        code = verify_lease(
            self.config.master,
            token,
            project_id=int(row["project_id"]),
            task_id=int(row["id"]),
            identity=identity or "",
            row_iteration=int(row["lease_iteration"]),
            row_jti=row["lease_jti"],
            now=now,
        )
        if code != "OK":
            self._lease_event(int(task_id), code, principal)
            raise FedError(code)

    def _lease_event(self, task_id: int, code: str, principal: str) -> None:
        """Attribute a lease denial to the authenticated caller.

        Donor rejections record that donor as both actor and agent_id.
        Only a real steward principal is stored as actor ``steward``.
        """
        if principal == "@steward":
            actor, agent_id = "steward", ""
        elif principal and principal != "@anonymous":
            actor, agent_id = principal, principal
        else:
            actor, agent_id = "anonymous", ""
        now_text, _now = hub_stamp()
        with self.store._immediate():
            self._append_event_locked(
                "lease_rejected",
                actor,
                agent_id,
                str(task_id),
                {"task_id": task_id, "code": code},
                now_text,
            )

    def get_lease(self, task_id: int, agent_id: str, principal: str) -> dict[str, Any]:
        row = self.store._conn.execute("SELECT * FROM tasks WHERE id=?", (task_id,)).fetchone()
        holder = agent_id if principal == "@steward" else principal
        _text, now = hub_stamp()
        unexpired = bool(row and row["lease_expires_at"] and now < stamp_unix(row["lease_expires_at"]))
        ok = (
            row is not None
            and row["status"] in ("claimed", "in_progress")
            and row["claimed_by"] == holder
            and holder not in ("@anonymous", "@steward", "")
            and unexpired
        )
        if not ok:
            self._lease_event(task_id, "LEASE_MISMATCH", principal)
            raise FedError("LEASE_MISMATCH")
        token = self._mint(task_id, holder, "LEASE_MISMATCH")
        return {"ok": True, "lease_token": token, "task_id": task_id, "agent_id": holder}

    def _issue_from_result(self, name: str, result: Any) -> str:
        task_id, agent_id = self._claimed_identity(name, result)
        return self._mint(task_id, agent_id, "LEASE_SUPERSEDED")

    def _claimed_identity(self, name: str, result: Any) -> tuple[int, str]:
        if name == "claim_next_task" and isinstance(result, dict):
            task = result.get("task") or {}
            return int(task["id"]), str(task.get("claimed_by") or "")
        if isinstance(result, Task):
            return int(result.id), str(result.claimed_by or "")
        if isinstance(result, dict):
            return int(result["id"]), str(result.get("claimed_by") or "")
        raise FedError("LEASE_SUPERSEDED")

    def _mint(self, task_id: int, agent_id: str, fail_code: str) -> str:
        if self.config.master is None:
            raise FedError("FEDERATION_DISABLED")
        jti = secrets.token_hex(16)
        with self.store._immediate():
            row = self.store._conn.execute(
                "SELECT project_id, claimed_by, lease_iteration, lease_expires_at, status"
                " FROM tasks WHERE id=?",
                (task_id,),
            ).fetchone()
            if (
                row is None
                or row["claimed_by"] != agent_id
                or not row["lease_expires_at"]
                or row["status"] not in ("claimed", "in_progress")
            ):
                raise FedError(fail_code)
            exp = stamp_unix(row["lease_expires_at"])
            iteration = int(row["lease_iteration"])
            cur = self.store._conn.execute(
                "UPDATE tasks SET lease_jti=? WHERE id=? AND claimed_by=? AND lease_iteration=?"
                " AND status IN ('claimed','in_progress')",
                (jti, task_id, agent_id, iteration),
            )
            if cur.rowcount != 1:
                raise FedError(fail_code)
            payload = {
                "v": 1,
                "p": int(row["project_id"]),
                "t": int(task_id),
                "a": agent_id,
                "i": iteration,
                "exp": exp,
                "jti": jti,
            }
            return mint_lease(self.config.master, payload)

    def _nudge_unchanged_expiry(self, task_id: Any, token: str) -> None:
        """A frozen clock renews a 900s lease onto the same instant. Move it one second so the new token's exp differs."""
        if not _is_int(task_id) or not token or self.config.master is None:
            return
        try:
            head = token.rsplit(".", 1)[0]
            payload = json.loads(b64u_dec(head[len(LEASE_PREFIX):]))
            previous = int(payload["exp"])
        except Exception:
            return
        row = self.store._conn.execute(
            "SELECT lease_expires_at FROM tasks WHERE id=?", (task_id,)
        ).fetchone()
        if row is None or not row["lease_expires_at"]:
            return
        if stamp_unix(row["lease_expires_at"]) != previous:
            return
        nudged = (
            datetime.fromisoformat(row["lease_expires_at"]) + timedelta(seconds=1)
        ).isoformat(timespec="seconds")
        with self.store._immediate():
            self.store._conn.execute(
                "UPDATE tasks SET lease_expires_at=? WHERE id=?", (nudged, task_id)
            )

    def _review_status(self, result: Any) -> Any:
        if isinstance(result, BaseModel):
            data = result.model_dump()
        elif isinstance(result, dict):
            data = dict(result)
        else:
            return result
        task_id = data.get("task_id")
        if not _is_int(task_id):
            return data
        row = self.store._conn.execute(
            "SELECT status FROM tasks WHERE id=?", (task_id,)
        ).fetchone()
        if row is not None and row["status"] == "in_review":
            data["status"] = "in_review"
        return data

    def _attach_lease(self, name: str, result: Any, token: Optional[str]) -> Any:
        if name == "claim_next_task" and isinstance(result, dict):
            out = dict(result)
            out["lease_token"] = token
            return out
        if isinstance(result, Task):
            data = result.model_dump()
        elif isinstance(result, dict):
            data = dict(result)
        else:
            return result
        data["lease_token"] = token
        return data


class TaskWithLease(Task):
    lease_token: Optional[str] = None


def entry_hash(prev_hash: str, row: dict[str, Any]) -> str:
    body = {field: row[field] for field in FED_HASH_FIELDS}
    raw = prev_hash + canon_json(body)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()
