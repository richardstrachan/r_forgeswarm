# ForgeSwarm v0.5 — Frozen Contract + Acceptance Spec (spec/v0.5)

Base: v0.4 main `b57a01ca3d0607ec244b9d95fa303722bf3b3828`. Author: poop-bot-jr (Mission #4, Project #5, Task #10). Status: frozen for review.
Theme: remote donor federation and authenticated transport — invites/enrollment, HMAC-signed donor requests, signed task leases, per-donor rate limits/revocation/quarantine, remote-safe HTTP.
Contract style: the acceptance tests are the spec; `acceptance/v0.5/contract.py` mirrors §3–§10 constants and `acceptance/v0.5/fed_ref.py` is a byte-identical copy of `ref_v05.py` (oracle); the server must not import either. Integer math only. Stdlib crypto only (`hmac`, `hashlib`, `secrets`, `base64`); zero new runtime dependencies.

## 0. Live v0.4 facts this spec is built on (verified in code at b57a01c)
- 46 MCP tools (v0.3 39 + v0.4 7). Deps: `mcp>=1.10.0,<2` (venv 1.30.0), `pydantic>=2.7`. `cryptography` 51.0.0 is present in the venv only transitively and is NOT a declared dependency → v0.5 must not import it.
- HTTP: FastMCP streamable-http (`/mcp`) + `custom_route`s on one Starlette app. `/steer/*` = exact `Bearer` steer token (`hmac.compare_digest`) + v0.3 Origin rule (`urlsplit(Origin).netloc == Host`, absent Origin allowed) → 401 `UNAUTHORIZED` / 403 `CSRF_ORIGIN`. `GET /`, `/api/state`, `/api/routing` public, Origin-checked; `GET /` CSP `default-src 'none'; script-src 'nonce-N'; style-src 'nonce-N'; connect-src 'self'; img-src 'self'; base-uri 'none'; form-action 'self'`.
- Host: FastMCP applies DNS-rebinding protection (`allowed_hosts=["127.0.0.1:*","localhost:*","[::1]:*"]`, plain-text 421/403) ONLY to `/mcp` and ONLY when bound to a loopback host; custom routes have no Host check at all; binding `0.0.0.0` disables it entirely (O1, O3).
- `PUT /artifacts/{sha}` is an unauthenticated write; `GET /artifacts/{sha}` unauthenticated read (O2).
- Tables: v0.2 `projects tasks task_deps context decisions submissions reviews checks discussions discussion_posts agents`; v0.3 `roster donors claim_events blobs artifacts refs ref_history ledger votes audit_log proposals proposal_electorate`; v0.4 `role_events donor_scores probes tier_pins tier_state tier_history dispatch_log`. Migration idiom: `CREATE TABLE IF NOT EXISTS` + `Store._migrate.add(table,name,ddl)` + `install_*_triggers`.
- `donors.secret_sha256` = sha256(hex secret) is the v0.3 vote/probe credential (`cast_vote.secret`, `start_probe.secret`, `submit_probe.secret`). `register_donor` is unauthenticated and appends audit `donor_registered`.
- Leases: `claim_task` default 900 s; `claim_next_task` default 30 s (`DISPATCH_DEFAULT_LEASE_SECONDS`); `update_task` renews to now+900 s; `submit_for_review` keeps `claimed_by`, sets `status='in_review'`, `lease_expires_at=NULL`; `post_review(request_changes)` re-grants `claimed_by=submitter` with a fresh lease; `claim_task` strips `agent_id` (O4). Expired leases are released lazily (`_release_expired_leases`).
- Domain clock: `FORGESWARM_TEST_MODE=1` freezes; `POST /steer/_test/advance {"seconds":int}`. Hub unix time `now = int(datetime.fromisoformat(domain_clock.now()).timestamp())`.
- CRITICAL compat pins (frozen): v0.4 `test_f04` asserts the EXACT tool list `V03_TOOLS+V04_TOOLS` and EXACT input-schema property sets for all 46 tools; v0.4 `test_e02` asserts `set(/api/state body) == {"ok",*STATE_KEYS}`; v0.3 asserts exact audit kind lists and exact ledger rows; `tests/test_v03_audit.py` sends `Host: testserver`; frozen `support.start_http_server` copies `os.environ` (O5–O7).
- Consequence (normative): with `FORGESWARM_FEDERATION_MODE` unset/`off` and no hardening env var set, v0.5 is observably identical to v0.4 on every existing route, tool list, tool schema, response key set, audit row and ledger row.

## 1. Scope (5 areas + compat)
A. Remote donor onboarding & invites (§3). B. Signed donor transport & replay protection (§4). C. Signed task leases & handoff integrity (§5). D. Per-donor rate limiting, revocation, quarantine, isolated federation event log (§6). E. Remote-safe HTTP & steering hardening (§7). F. 100% additive backward compatibility (§8), tool/route matrix (§9), error codes (§10), golden vectors (§11), acceptance matrix (§12).

## 2. SQLite schema (additive; exact DDL, executed in `_migrate` after `V4_SCHEMA`)
```sql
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
    kind TEXT NOT NULL CHECK (kind IN ('invite_created','invite_revoked','enrolled','reenrolled','donor_revoked','donor_quarantined','donor_restored','donor_rate_set','project_federation_set','replay_rejected','rate_limited','lease_rejected','agent_mismatch')),
    actor TEXT NOT NULL,
    agent_id TEXT NOT NULL DEFAULT '',
    subject TEXT NOT NULL DEFAULT '',
    payload TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    created_at TEXT NOT NULL,
    entry_hash TEXT NOT NULL
);
CREATE TRIGGER IF NOT EXISTS federation_events_no_update BEFORE UPDATE ON federation_events BEGIN SELECT RAISE(ABORT, 'immutable'); END;
CREATE TRIGGER IF NOT EXISTS federation_events_no_delete BEFORE DELETE ON federation_events BEGIN SELECT RAISE(ABORT, 'immutable'); END;
```
Additive ALTERs via `add(...)` then the lease-epoch trigger (exact; defaults keep every v0.2–v0.4 row valid):
```sql-alter
ALTER TABLE projects ADD COLUMN federation_required INTEGER NOT NULL DEFAULT 0;
ALTER TABLE tasks ADD COLUMN lease_iteration INTEGER NOT NULL DEFAULT 0;
ALTER TABLE tasks ADD COLUMN lease_jti TEXT;
CREATE TRIGGER IF NOT EXISTS tasks_v05_lease_epoch AFTER UPDATE OF claimed_by, status ON tasks
WHEN (OLD.claimed_by IS NOT NEW.claimed_by)
  OR (OLD.status NOT IN ('claimed','in_progress') AND NEW.status IN ('claimed','in_progress'))
  OR (OLD.status IN ('claimed','in_progress') AND NEW.status NOT IN ('claimed','in_progress'))
BEGIN
  UPDATE tasks SET lease_iteration = lease_iteration + 1, lease_jti = NULL WHERE id = NEW.id;
END;
```
Trigger rationale: covers every v0.2–v0.4 write path (claim, lazy expiry release, submit_for_review, request_changes re-grant, early-stop freeze, reopen_slice, revocation release) without editing them; `claimed↔in_progress` by the same holder does not bump. The inner UPDATE touches only `lease_iteration, lease_jti`, so it never re-fires. No v0.2–v0.4 table gains rows or loses columns; `tier_source` gains no new value (§3.4 uses `'steward'`).

## 3. Area A — Remote donor onboarding & invites
### 3.1 Hub master key and derived keys
- `FORGESWARM_FEDERATION_KEY_FILE` = path to a file holding exactly 64 lowercase hex chars (32 bytes) plus an optional single trailing `\n`. POSIX: file mode must be `0600` or `0400` (else startup `CONFIG_INVALID`); Windows: mode not checked. Required iff mode ≠ `off`; missing/unreadable → process exits code 2, first stderr line starts `FEDERATION_KEY_MISSING`. Malformed → exit 2 `CONFIG_INVALID`. The key and derived keys are never logged, returned, or written to SQLite.
- Derivation: RFC 5869 HKDF-SHA256, `salt=b"forgeswarm/v0.5"`, `L=32`: `K_enc=HKDF(M,b"donor-secret-enc")`, `K_mac=HKDF(M,b"donor-secret-mac")`, `K_lease=HKDF(M,b"lease-sign")`, `K_invite=HKDF(M,b"invite-digest")`. Reference: `hkdf()/keys()` in `ref_v05.py`.
### 3.2 Invites
- Token: `"fsi1_" + base64url_nopad(secrets.token_bytes(32))` (regex `^fsi1_[A-Za-z0-9_-]{43}$`). Stored ONLY as `token_digest = hex(HMAC-SHA256(K_invite, token_ascii))` (peppered; a DB-only leak cannot test guesses). Plaintext returned exactly once in the create response; never logged, listed, evented, or echoed in errors.
- Create (steward): `POST /steer/invites` / MCP `create_invite`. Body/args (all optional): `expires_in_seconds` int 1..2592000 (default 86400) → `expires_at = now + expires_in_seconds`; `max_uses` int 1..1000 (default 1); `initial_tier` ∈ {`tier0`,`tier1`} (default `tier0`; `tier2` never via invite — P3); `capabilities` list[str] ≤32 items, each `^[a-z0-9][a-z0-9_-]{0,63}$`, or null (no bound); `quota` object with keys ⊆ {`call_cap`,`byte_cap`,`token_cap`,`rate_per_min`,`rate_burst`,`rate_interval_s`}, int values within the DDL CHECK ranges; `agent_id` (bind invite to one agent id, `AGENT_RE`); `note` str ≤200. Any violation (wrong type, bool for int, unknown key, out of range) → 400 `FED_PARAM_INVALID`, no row, no event. Response `{"ok":true,"invite":INVITE_PUBLIC,"invite_token":"fsi1_…"}`; event `invite_created` payload `{"invite_id","expires_at","max_uses","initial_tier","bound_agent_id"}`.
- `INVITE_PUBLIC` keys (exact): `id, created_at, expires_at, max_uses, uses, remaining, initial_tier, capabilities, quota, agent_id, note, revoked_at, status`; `quota` has all 6 keys (null when unset); `status` precedence `revoked > exhausted (uses==max_uses) > expired (now >= expires_at) > active`.
- List: `GET /steer/invites?include_inactive=0|1` (default 0 = active only) / MCP `list_invites(include_inactive=False)` → `{"ok":true,"invites":[INVITE_PUBLIC…]}` ordered by id.
- Revoke: `POST /steer/invites/{id}/revoke` body `{"reason"?:str}` / MCP `revoke_invite(invite_id, reason="")` → sets `revoked_at=now` once; repeat is idempotent (same `revoked_at`, no second event); unknown id → 404 `INVITE_INVALID`. Event `invite_revoked` `{"invite_id","reason"}`.
### 3.3 Donor secret at rest (why recoverable, and the envelope)
HMAC verification needs the exact key at the hub, so a one-way digest (sha256/Argon2/scrypt) cannot verify a signature; the hub must recover the 32-byte secret. v0.5 stores it in an authenticated envelope keyed from the master key (stdlib-only AEAD, zero new deps):
`nonce = secrets.token_bytes(16)`; `KS_i = HMAC-SHA256(K_enc, nonce || uint32_be(i))`, keystream = `KS_0||KS_1…` truncated; `ct = secret XOR keystream`; `aad = b"donor:" + agent_id_ascii + b":" + str(secret_epoch)`; `tag = HMAC-SHA256(K_mac, b"FSENC1" || aad || nonce || ct)`; `secret_enc = "fsenc1." + base64url_nopad(nonce||ct||tag)`. Open = recompute tag, `hmac.compare_digest`, then XOR. AAD binds the envelope to (agent, epoch): swapping or replaying envelopes across donors/epochs fails. Any open failure surfaces externally only as `SIGNATURE_INVALID` (never 500, never a distinct code). Considered/rejected: AES-256-GCM via `cryptography` (undeclared dep, P4); deterministic `secret = HMAC(M, agent||epoch)` (no storage, but secret becomes a pure function of M and identity — rejected so secrets stay independently random).
### 3.4 Enrollment
- Transports: public HTTP `POST /api/enroll` body `{"invite_token","agent_id","capabilities"?}` and MCP `enroll_donor(invite_token, agent_id, capabilities=None)` (registered only when mode ≠ off). The invite token is the sole credential; steward tokens are never required or revealed; `Authorization` on `/api/enroll` is ignored. Host/Origin/HTTPS rules of §7 apply. Mode `off` → 409 `FEDERATION_DISABLED`.
- Validation order (first failure wins): mode → `FEDERATION_DISABLED`; enroll-failure limiter (§6.1, key `enroll`) exhausted → 429 `RATE_LIMITED`; `agent_id` matches `AGENT_RE = ^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$` and `capabilities` valid → else 400 `FED_PARAM_INVALID`; token regex → else 403 `INVITE_INVALID`; digest lookup → none: 403 `INVITE_INVALID`; `revoked_at` → 403 `INVITE_REVOKED`; `uses >= max_uses` → 403 `INVITE_EXHAUSTED`; `now >= expires_at` → 403 `INVITE_EXPIRED`; `bound_agent_id` set and ≠ `agent_id` → 403 `INVITE_INVALID` (binding not disclosed); agent exists in `donors` or `donor_federation` and invite not bound to it → 409 `DUPLICATE`. Every failure after the limiter step debits the `enroll` bucket; successes do not.
- Effect, one `BEGIN IMMEDIATE`: `UPDATE federation_invites SET uses=uses+1 WHERE id=? AND uses<max_uses AND revoked_at IS NULL AND expires_at>?` (rowcount≠1 → `INVITE_EXHAUSTED`, rollback); `secret = secrets.token_bytes(32)`; new donor: INSERT `roster` + `donors(agent_id, roster_id, secret_sha256=sha256(secret.hex()), tier=initial_tier, capabilities, call_cap, byte_cap, token_cap, rate_per_min, created_at)`, `INSERT OR IGNORE agents(id,'any',csv(caps),now)`, `donor_federation(status='active', secret_epoch=1, secret_enc=seal(…,1,…), invite_id, rate_burst, rate_interval_s)`; re-enroll (bound invite, existing agent): `secret_epoch+1`, new `secret_enc`, `donors.secret_sha256` replaced, `status='active'`, `federation_nonces` rows for agent deleted. If `initial_tier='tier1'`: `donors.tier='tier1', tier_source='steward'`, `tier_pins(source='steward', source_ref='invite:<id>', expires_at=now+86400)`, `tier_history(source='steward', reason='invite_set')`. Effective capabilities: invite `capabilities` null → requested; else requested∩invite (requested omitted → invite list); sorted unique. INSERT `federation_enrollments`; event `enrolled`/`reenrolled` payload exactly `{"agent_id","invite_id","secret_epoch","tier"}`. Writes ZERO `audit_log` and ZERO `ledger` rows (P1).
- Response 200 (exact keys `ENROLL_KEYS`): `{"ok":true,"agent_id","tier","weight","capabilities","secret_epoch","donor_secret":<64 lowercase hex>,"signing":{"scheme":"FS-HMAC-SHA256-v1","skew_seconds":300,"headers":["X-FS-Agent","X-FS-Timestamp","X-FS-Nonce","X-FS-Signature"]},"hub_time":<now>}`. `donor_secret` appears in this one response only. Enrolled donors still face v0.4 calibration (`CALIBRATION_REQUIRED`) before `claim_next_task`.

## 4. Area B — Signed donor transport & replay protection
### 4.1 Modes
`FORGESWARM_FEDERATION_MODE` ∈ {`off`,`optional`,`required`} (default `off`; any other value → exit 2 `CONFIG_INVALID`; mode ≠ off with `--transport stdio` → exit 2 `CONFIG_INVALID`). Project flag `projects.federation_required` (default 0) set only via `POST /steer/federation {"project_id":int,"federation_required":0|1}` (mode off → 409 `FEDERATION_DISABLED`; event `project_federation_set`). `project_federated(p) := mode=='required' OR p.federation_required==1`. Mode `off` with `federation_required=1` (left from an earlier run) fails closed: attributed tools on that project → `FEDERATION_DISABLED`.
### 4.2 Canonical request (byte-exact)
Headers: `X-FS-Agent` (`AGENT_RE`), `X-FS-Timestamp` (unix seconds, `^(0|[1-9][0-9]{0,11})$`), `X-FS-Nonce` (`^[0-9a-f]{32}$`), `X-FS-Signature` (`^v1=[0-9a-f]{64}$`).
`canonical = "FS-HMAC-SHA256-v1" LF METHOD LF PATH_WITH_QUERY LF AGENT_ID LF TIMESTAMP LF NONCE LF hex(sha256(raw_body))` — ASCII, `LF`=`\n`, no trailing LF; `METHOD` uppercase; `PATH_WITH_QUERY` = ASGI `scope["raw_path"]` decoded ASCII, plus `"?" + scope["query_string"]` iff query non-empty (no normalization, no re-encoding); empty body hashes to `e3b0c442…b855`. `signature = "v1=" + hex(HMAC-SHA256(donor_secret_32_bytes, canonical))`. Every HTTP request (MCP `initialize`, `notifications/*`, `tools/call`, SSE `GET /mcp`, `DELETE /mcp`) is signed independently; reference client = `httpx.Auth` subclass `FsSigner` in `acceptance/v0.5/support.py`.
### 4.3 Verification order (normative; `verify_request()` in oracle)
Applies to signed-scope paths (`/mcp`, `PUT|GET /artifacts/{sha}`) when mode ≠ off:
1. Body read with cap 4194304 bytes → over: 413 `BODY_TOO_LARGE` (before any crypto, no nonce row).
2. Principal: `Authorization` present AND any `X-FS-*` present → 400 `SIGNATURE_MALFORMED`. `Authorization` only → exact steer bearer → principal `@steward`, else 401 `UNAUTHORIZED`. No auth headers → `required`: 401 `SIGNATURE_REQUIRED`; `optional`: principal `@anonymous`.
3. Any of the 4 headers missing or regex-invalid → 400 `SIGNATURE_MALFORMED`.
4. `|now - ts| > SKEW` → 401 `SIGNATURE_EXPIRED` (`SKEW = FORGESWARM_FED_SKEW_SECONDS`, int 30..900, default 300; `|Δ|=300` accepted, 301 rejected).
5. Load `donor_federation` row; missing → 401 `SIGNATURE_INVALID` (identical body to bad MAC; no enumeration). Open envelope (failure → `SIGNATURE_INVALID`). `hmac.compare_digest(sig, expected)` → mismatch 401 `SIGNATURE_INVALID`.
6. `status=='revoked'` → 403 `DONOR_REVOKED` (only after proof of key possession).
7. One `BEGIN IMMEDIATE`: `DELETE FROM federation_nonces WHERE ts < now - 2*SKEW`; `INSERT federation_nonces(agent_id, nonce, ts, seen_at=now)`; PK conflict → 401 `REPLAY_DETECTED` + event `replay_rejected` `{"nonce_prefix":nonce[:8]}`; then rate bucket `donor:<agent_id>` (§6.1) → deny: 429 `RATE_LIMITED`, header `Retry-After: <retry_after>`, body `{"ok":false,"code":"RATE_LIMITED","retry_after":int}` (nonce stays consumed); `donor_federation.last_seen_at=now`. Commit.
8. Principal = agent id → `scope["state"]["fs_principal"]`; tools read it via FastMCP `Context` (`ctx.request_context.request.state`); the `Context` parameter is excluded from input schemas.
Retention proof: a nonce row is deleted only once `ts < now-2*SKEW`, at which point step 4 already rejects that timestamp, so no accepted replay is possible. Middleware rejection bodies are `{"ok":false,"code":CODE}`; in-process counters per code feed `/api/federation.rejections`. Unauthenticated failures are counted, never written to SQLite.
### 4.4 Tool gate (mode ≠ off; runs before the v0.2–v0.4 tool body)
`R(call) := project_federated(project(call)) OR agent_id_arg ∈ donor_federation`. Project resolution: `project_id` arg; else `task_id`→tasks; `submission_id`→submissions→tasks; `discussion_id`→discussions; `proposal_id`→proposals; else none (`project_federated` false unless mode `required`).
- `@anonymous` (optional mode only): public-read and caller-independent tools allowed; attributed tools allowed iff `NOT R` else tool error `SIGNATURE_REQUIRED`; steward-only → `UNAUTHORIZED`; hub-admin allowed (v0.4 behavior).
- agent principal X: steward-only and hub-admin → `UNAUTHORIZED`; `status=='quarantined'` + attributed/caller-independent → `DONOR_QUARANTINED`; attributed: `agent_id` arg `""`/omitted → substituted with X; else must equal X byte-exactly (no strip, case-sensitive) → `AGENT_MISMATCH` + event `agent_mismatch` `{"claimed":arg[:64],"tool"}`; `register_agent` only for `agent_id==X` and never alters `donors` caps; `secret` args of `cast_vote/start_probe/submit_probe` are not checked (signature proves possession; donors SHOULD send `""`).
- `@steward`: everything allowed, `agent_id` as given, `secret` checked as v0.3, lease rules (§5) still apply.
- Atomicity vs revocation: a per-process federation RW lock — every gated attributed call holds it shared from gate through tool body; `revoke_donor`/quarantine hold it exclusive. After revoke returns, no call by that donor can mutate (single hub process — P12).

## 5. Area C — Signed task leases & handoff integrity
### 5.1 Token
`payload = {"v":1,"p":project_id,"t":task_id,"a":agent_id,"i":lease_iteration,"exp":unix(lease_expires_at),"jti":hex(secrets.token_bytes(16))}`; `head = "fsl1." + base64url_nopad(canon_json(payload))` where `canon_json = json.dumps(sort_keys=True, separators=(",",":"), ensure_ascii=True)`; `token = head + "." + base64url_nopad(HMAC-SHA256(K_lease, head_ascii))` (regex `^fsl1\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]{43}$`).
### 5.2 Issue / renew / rotate (lease context ⇔ `R(call)`)
- `claim_task`, `claim_next_task` (fed modes) return the v0.4 task fields plus `"lease_token"`: minted after the claim commits by `UPDATE tasks SET lease_jti=? WHERE id=? AND claimed_by=? AND lease_iteration=?` (rowcount≠1 → `LEASE_SUPERSEDED`); `null` when not in lease context.
- `update_task(…, lease_token)` (lease context): verify (§5.3), run v0.2 renewal, mint a new token (same `i`, new `exp`, new `jti`); response adds `"lease_token"`. The previous token → `LEASE_SUPERSEDED`.
- `get_lease(task_id, agent_id)`: if task `status ∈ {claimed,in_progress}` and `claimed_by == principal` and lease unexpired → mint fresh token (rotates `jti`); else `LEASE_MISMATCH`. Used after `request_changes` re-grant or when a project flips to federated mid-claim.
- Enforced (lease context): `update_task`, `submit_for_review`, `complete_task`, `run_checks` take `lease_token` (default `""`). Outside lease context the arg is ignored and v0.4 semantics are exact. v0.2–v0.4 claimant/expiry checks still run after the lease check (defense in depth).
### 5.3 Verification order (normative; `verify_lease()` in oracle)
`""` → `LEASE_REQUIRED`; regex/MAC (`compare_digest`)/JSON/`v==1`/exact key set `{v,p,t,a,i,exp,jti}` → `LEASE_INVALID`; `p`,`t` ≠ call target or `a` ≠ principal (steward: ≠ `tasks.claimed_by`) → `LEASE_MISMATCH`; `now >= exp` → `LEASE_EXPIRED`; `i ≠ tasks.lease_iteration` or `jti ≠ tasks.lease_jti` → `LEASE_SUPERSEDED`. Expiry is checked before iteration so the code does not depend on lazy release timing. Authenticated rejections append event `lease_rejected` `{"task_id","code"}`.
### 5.4 Iteration semantics
`tasks.lease_iteration` increments (trigger §2) on: claim, expiry release, reclaim, submit_for_review, request_changes re-grant, early-stop freeze, reopen_slice, revocation/quarantine release; unchanged on `claimed↔in_progress`. `lease_jti` reset to NULL on every bump. Note `tasks.iteration` (v0.2 review iteration) is untouched and distinct.

## 6. Area D — Rate limiting, revocation, quarantine, federation log
### 6.1 Deterministic integer token bucket (`bucket_step()` in oracle)
State `(tokens,last_ts)` in `federation_buckets`; absent → `(B, now)`. `elapsed = max(0, now-last)`; `add = elapsed // I`; if `add>0`: `tokens=min(B,tokens+add)`, `last += add*I`; if `tokens==B`: `last=now`; allow iff `tokens>=1` (then `tokens-=1`), else deny with `retry_after = I - (now-last)` (∈ [1, I]). Cost 1 per signed HTTP request (P8). Keys/params: `donor:<agent>` → `B = donor_federation.rate_burst ?? FORGESWARM_FED_RATE_BURST (default 60)`, `I = donor_federation.rate_interval_s ?? FORGESWARM_FED_RATE_INTERVAL_S (default 1)`; `enroll` → B=10, I=6, debited by failed enrollments only (P11). `@steward` is never rate limited. Override: `POST /steer/donor-rate {"agent_id","rate_burst":int|null,"rate_interval_s":int|null}` (event `donor_rate_set`). `denied_streak`: allow → 0; deny → +1; event `rate_limited` `{"retry_after"}` only on 0→1. The v0.3 `rate_per_min` claim gate (`RATE_LIMITED`, `claim_events`) is unchanged and independent.
### 6.2 Revocation & quarantine
`POST /steer/donor-revoke {"agent_id","mode"?: "revoke"|"quarantine" (default "revoke"),"reason"?: str≤200}` / MCP `revoke_donor(agent_id, mode="revoke", reason="")`. Not in `donors` → 404 `AGENT_UNKNOWN`; no `donor_federation` row → 404 `DONOR_NOT_FEDERATED`; already revoked → 409 `DONOR_REVOKED`. One `BEGIN IMMEDIATE` under the exclusive RW lock: set `status`, `status_changed_at=now`, `status_reason`; `UPDATE tasks SET status='open', claimed_by=NULL, lease_expires_at=NULL WHERE claimed_by=? AND status IN ('claimed','in_progress')` (trigger bumps `lease_iteration`); `UPDATE probes SET status='expired', closed_at=now WHERE agent_id=? AND status='open'`; `in_review` tasks untouched (reviewers decide). No `role_events`, `audit_log`, `ledger` rows. Event `donor_revoked`/`donor_quarantined` `{"agent_id","reason","released_tasks":[ids],"expired_probes":[ids]}`. Response `{"ok":true,"agent_id","status","released_tasks","expired_probes"}`.
Effects: revoked → every signed request 403 `DONOR_REVOKED` at §4.3 step 6 (DB read per request, no cache); quarantined → authenticates, public reads allowed, attributed tools `DONOR_QUARANTINED`. `POST /steer/donor-restore {"agent_id","reason"?}` / MCP `restore_donor`: quarantined → active (event `donor_restored`); revoked → 409 `DONOR_REVOKED` (terminal for that secret; re-entry only by re-enrollment through a steward invite bound to that `agent_id`, which rotates the secret — P2).
### 6.3 Federation event log (isolated, append-only, hash-chained)
`federation_events` is separate from v0.3 `audit_log` and `ledger` (v0.3 exact-count tests untouched). `FED_HASH_FIELDS=(seq,kind,actor,agent_id,subject,payload,prev_hash,created_at)`; `entry_hash = sha256(prev_hash + canon_json({f: row[f] for f in FED_HASH_FIELDS}))`, genesis `"0"*64`, `seq` dense from 1, `payload` = canon_json string. Immutable triggers (§2). Read: `GET /steer/federation/events?after_seq=0&limit=100` (bearer; limit 1..500) → `{"ok":true,"entries":[…],"head":hex64}`; verify: `GET /steer/federation/verify` and MCP `verify_federation_log()` → `{"ok":true,"valid":bool,"count":int,"head":hex64,"first_bad_seq":int|null}`. Payloads never contain secrets, tokens, digests or envelopes.

## 7. Area E — Remote-safe HTTP & steering hardening
`hardening_active := mode≠off OR any of FORGESWARM_ALLOWED_HOSTS / FORGESWARM_ALLOWED_ORIGINS / FORGESWARM_REQUIRE_HTTPS set`. When inactive, the outermost ASGI middleware is a pure pass-through (P7: `tests/test_v03_audit.py` uses `Host: testserver`). When active, order per request (before routing, all paths incl. `/mcp`):
1. Host: `FORGESWARM_ALLOWED_HOSTS` comma list (default when mode≠off and unset: `127.0.0.1,localhost,[::1]`); entry without port matches any port; entry with port matches exactly; comparison exact, lowercase, no suffix/prefix matching; missing Host → reject. Fail → 421 `HOST_NOT_ALLOWED`. When set, `create_server` also passes FastMCP `TransportSecuritySettings(enable_dns_rebinding_protection=True, allowed_hosts=…, allowed_origins=…)` derived from the same lists so `/mcp` agrees.
2. HTTPS: `FORGESWARM_REQUIRE_HTTPS=1` → effective scheme must be `https`. Effective scheme = ASGI `scope["scheme"]`, except when `FORGESWARM_TRUST_PROXY` (comma CIDR list) contains the TCP peer `scope["client"][0]`: then first comma-item of `X-Forwarded-Proto`, stripped, lowercased. Untrusted peers' `X-Forwarded-*` are ignored. Fail → 403 `HTTPS_REQUIRED`; `GET /healthz` exempt. Effective https → `Strict-Transport-Security: max-age=31536000`.
3. Origin (present only): allowed iff `urlsplit(Origin).netloc == Host` (v0.3 rule) OR exact match in `FORGESWARM_ALLOWED_ORIGINS` (`scheme://host[:port]`; any `*` entry → exit 2 `CONFIG_INVALID`). Fail → 403 `CSRF_ORIGIN` (code reused so frozen assertions hold). Allowlisted cross-origin responses: `Access-Control-Allow-Origin: <origin>`, `Vary: Origin`; never `*`, never `Access-Control-Allow-Credentials`. `OPTIONS` preflight from allowlisted origin → 204 with `Access-Control-Allow-Methods: GET, POST, PUT, DELETE, OPTIONS`, `Access-Control-Allow-Headers: Authorization, Content-Type, Mcp-Session-Id, MCP-Protocol-Version, X-FS-Agent, X-FS-Timestamp, X-FS-Nonce, X-FS-Signature`, `Access-Control-Max-Age: 600`; otherwise 403 `CSRF_ORIGIN`.
4. Federation auth (§4.3) for signed-scope paths when mode≠off. In mode `required`, `PUT|GET /artifacts/{sha}` require a principal (`SIGNATURE_REQUIRED` otherwise); `GET /`, `/api/state`, `/api/routing`, `/api/federation`, `/healthz`, `/readyz` stay public reads (P5).
Endpoints (all modes): `GET /healthz` → 200 `{"ok":true}` (no DB). `GET /readyz` → 200 `{"ok":true,"db":true,"federation":"off"|"ready"}` or 503 `{"ok":false,"code":"NOT_READY"}` when `SELECT 1` fails; test mode adds `POST /steer/_test/fail-ready {"fail":bool}` (bearer) to force the 503 path. `GET /api/federation` (public, Origin-checked) exact keys `FED_STATE_KEYS = ok, mode, version, ready, signing_scheme, lease_scheme, skew_seconds, nonce_retention_seconds, require_https, trust_proxy, donors, invites, federated_projects, events, rejections` with `version="0.5"`, `signing_scheme="FS-HMAC-SHA256-v1"`, `lease_scheme="fsl1"`, `nonce_retention_seconds=2*SKEW`, `trust_proxy` bool, `donors={"active","quarantined","revoked"}` ints, `invites={"active"}`, `federated_projects=[ids]`, `events={"count","head"}`, `rejections={code:int}`.
Console `GET /` (additive): `<section data-testid="federation-panel">` with `<pre>` elements `data-testid` = `fed-mode`, `fed-donors-active`, `fed-donors-quarantined`, `fed-donors-revoked`, `fed-invites-active`, `fed-events-head`, filled by the existing nonce'd script from `fetch('/api/federation')` via `textContent` only; CSP string unchanged; page contains no `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write`, and no `http://`/`https://` URL.
Secret hygiene (normative): invite tokens, donor secrets (hex or raw), `secret_enc`, `token_digest`, master/derived keys, steer token never appear in any HTTP response other than their single creation response, in `/api/state`, `/api/routing`, `/api/federation`, `federation_events`, error bodies, or hub stdout/stderr logs. `/api/state` and `/api/routing` key sets are unchanged from v0.4 in every mode.

## 8. Area F — 100% additive backward compatibility
- Zero modifications to `tests/**`, `acceptance/v0.2/**` (25 tests), `acceptance/v0.3/**` (45), `acceptance/v0.4/**` (75) and their `MANIFEST.sha256` files; `pyproject.toml` dependencies unchanged (version string may bump to `0.5.0`).
- Schema strictly additive (§2): new tables + `ALTER TABLE … ADD COLUMN … DEFAULT` + one AFTER trigger touching only new columns; migration idempotent; opening a v0.4 DB preserves every row count.
- Conditional registration: the 9 v0.5 tools and the `lease_token` schema extension are registered only when mode ≠ off; mode off exposes exactly the 46 v0.4 tools with byte-identical schemas.
- Mode off: new steward routes return 409 `FEDERATION_DISABLED` after the bearer check; `/api/enroll` 409; `X-FS-*`/`Authorization` on `/mcp` ignored; no `federation_*` row written by any v0.2–v0.4 flow.
- CI: frozen suites run with `FORGESWARM_FEDERATION_MODE`, `FORGESWARM_ALLOWED_*`, `FORGESWARM_REQUIRE_HTTPS`, `FORGESWARM_TRUST_PROXY` unset (frozen supports copy `os.environ`); `acceptance/v0.5/support.py` sets them per spawned server. Ubuntu + Windows.
- Locking: `acceptance/v0.5/MANIFEST.sha256` lists sha256 of every file under `acceptance/v0.5/` (sorted, `sha256  path`), excluding itself; Task #12 may not edit any listed file.

## 9. MCP tool & HTTP route matrix
New MCP tools (mode ≠ off; 46 + 9 = 55). Schemas (required, properties):
| tool | class | required | properties |
|---|---|---|---|
| enroll_donor | invite-auth | invite_token, agent_id | agent_id, capabilities, invite_token |
| get_lease | attributed | task_id, agent_id | agent_id, task_id |
| get_federation | public-read | — | — |
| verify_federation_log | public-read | — | — |
| create_invite | steward-only | — | agent_id, capabilities, expires_in_seconds, initial_tier, max_uses, note, quota |
| list_invites | steward-only | — | include_inactive |
| revoke_invite | steward-only | invite_id | invite_id, reason |
| revoke_donor | steward-only | agent_id | agent_id, mode, reason |
| restore_donor | steward-only | agent_id | agent_id, reason |
Extended (mode ≠ off): `update_task`, `submit_for_review`, `complete_task`, `run_checks` gain optional property `lease_token`; `claim_task`, `claim_next_task` outputs gain `lease_token`. No other schema change.
Classes of the 55 tools: public-read (24): list_projects list_tasks get_task_graph list_decisions get_frontier_brief get_briefing get_review_queue list_discussions list_workflow_templates get_workflow_template get_retrospective get_donor artifact_get artifact_list artifact_refs artifact_diff list_proposals get_ledger verify_ledger get_probe get_routing verify_scores get_federation verify_federation_log. attributed (22): submit_plan claim_task update_task complete_task submit_for_review post_review run_checks save_context record_decision open_discussion post_to_discussion resolve_discussion artifact_put artifact_promote create_proposal cast_vote start_probe submit_probe claim_next_task search_context register_agent get_lease. steward-only (5): create_invite list_invites revoke_invite revoke_donor restore_donor. hub-admin (2): create_project register_donor (anonymous allowed in `optional`; `@steward` only in `required`; donors never). invite-auth (1): enroll_donor. caller-independent (1): evaluate_tiers.
Lease-enforced in lease context: update_task submit_for_review complete_task run_checks. Lease-issuing: claim_task claim_next_task update_task get_lease.
New HTTP routes (steward = Bearer + Origin; status codes per §10):
| method path | auth | notes |
|---|---|---|
| POST /api/enroll | invite token | §3.4 |
| GET /api/federation | public | §7 |
| GET /healthz | public | HTTPS-exempt |
| GET /readyz | public | 200/503 |
| POST /steer/invites | steward | create |
| GET /steer/invites | steward | list |
| POST /steer/invites/{id}/revoke | steward | revoke |
| POST /steer/donor-revoke | steward | revoke/quarantine |
| POST /steer/donor-restore | steward | quarantine → active |
| POST /steer/donor-rate | steward | bucket override |
| POST /steer/federation | steward | project flag |
| GET /steer/federation/events | steward | chain read |
| GET /steer/federation/verify | steward | chain verify |
| POST /steer/_test/fail-ready | steward | test mode only |
| OPTIONS * | — | preflight §7.3 |

## 10. Error codes
New (26) — HTTP status applies to middleware and HTTP routes; MCP tool errors use v0.3 text shape `"CODE: detail"`:
| FEDERATION_DISABLED | 409 | federation op while mode off / fail-closed flag |
| FED_PARAM_INVALID | 400 | invite/enroll/rate/flag parameter invalid |
| INVITE_INVALID | 403 (404 on revoke route) | unknown/malformed token, bound-agent mismatch, unknown invite id |
| INVITE_EXPIRED | 403 | now >= expires_at |
| INVITE_EXHAUSTED | 403 | uses == max_uses |
| INVITE_REVOKED | 403 | revoked_at set |
| SIGNATURE_REQUIRED | 401 | unsigned where R or mode required |
| SIGNATURE_MALFORMED | 400 | header missing/invalid or bearer+signature mix |
| SIGNATURE_INVALID | 401 | bad MAC, unknown/unfederated agent, envelope failure |
| SIGNATURE_EXPIRED | 401 | timestamp skew > SKEW |
| REPLAY_DETECTED | 401 | nonce reused within retention |
| AGENT_MISMATCH | 403 | agent_id arg ≠ signed principal |
| DONOR_REVOKED | 403 (409 on revoke/restore routes) | donor revoked |
| DONOR_QUARANTINED | 403 | quarantined donor on attributed tool |
| DONOR_NOT_FEDERATED | 404 | revoke/restore/rate on donor without federation row |
| LEASE_REQUIRED | 409 | lease context, empty lease_token |
| LEASE_INVALID | 409 | format/MAC/payload invalid |
| LEASE_EXPIRED | 409 | now >= exp |
| LEASE_SUPERSEDED | 409 | iteration or jti not current |
| LEASE_MISMATCH | 409 | token bound to other project/task/agent, or get_lease by non-holder |
| HOST_NOT_ALLOWED | 421 | Host not in allowlist |
| HTTPS_REQUIRED | 403 | REQUIRE_HTTPS and effective scheme http |
| BODY_TOO_LARGE | 413 | body > 4194304 bytes in signed scope |
| NOT_READY | 503 | readiness probe failed |
| CONFIG_INVALID | exit 2 | bad mode, bad key file, `*` origin, stdio+federation |
| FEDERATION_KEY_MISSING | exit 2 | mode≠off without key file |
Reused unchanged (5): `UNAUTHORIZED` (401; steer bearer, steward-only tools), `CSRF_ORIGIN` (403), `RATE_LIMITED` (429 + `Retry-After` in v0.5 paths; v0.3 claim gate unchanged), `DUPLICATE` (409 enroll collision), `AGENT_UNKNOWN` (404 revoke unknown agent).
Codes in table: 31. All 31 join `steering._HTTP_CODES`-equivalent mapping for v0.5 routes only; v0.4 routes keep their 400 mapping.

## 11. Golden vectors (oracle `ref_v05.py`; `python3 ref_v05.py` prints and self-tests)
Inputs: `M = sha256(b"forgeswarm-v0.5-golden-master")`; donor secret = bytes 0x00..0x1f; agent `donor-alpha`; epoch 1; envelope nonce = 16×0xA5; invite raw = 32×0x11; ts `1796342400`; nonce `00112233445566778899aabbccddeeff`; body `{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"claim_next_task","arguments":{"agent_id":"donor-alpha","project_id":5}}}`; lease payload p=5 t=12 a=donor-alpha i=3 exp=1796343300 jti=0f0e0d0c0b0a09080706050403020100; rate B=3 I=10 times 1000,1000,1000,1000,1005,1010,1035,1035,1035,1036.
- master_hex: `87c45b2e6bf213766338f877064e521cc5376cd83891c235925fe271504c5c2d`
- k_enc: `bb7ebdc8a68310fb8980f21dd9be6c426f39ff04ba36645528ea223a8e227ded`
- k_mac: `3be356e9cca989604328f36f8c217ee741b8d51b1c4f5edf0fd5e97758678817`
- k_lease: `1c0a28cf13f209a5a5b5c604352e06856f1781b38be0b28c031298b5cd8a7c37`
- k_invite: `9c006fa9ead4179142abd4a4169487290014fc9d078c968b1849b49312a37f75`
- invite_token: `fsi1_ERERERERERERERERERERERERERERERERERERERERERE`
- invite_digest: `9ef631a3f2c590e9c251035fa61ad9c1494d74e56b0d38eb0a96356388745825`
- secret_sha256: `6c86c6aac5fb24bcf5d9939cb7d7d5645ce39418f449e03b262dd4fa14b4b92b`
- envelope: `fsenc1.paWlpaWlpaWlpaWlpaWlpdPeTgNZtuMklpgQJgJfL_T6apS5KGhETXx4B49pEaztsuZnejMkOp60ahRbi3Rp6yW1PvH49SW35xTLKr2_Dwc`
- body_sha256: `9c839b06af6d645e343b8a2005c1ef46dea777a2c548256dedf453869a9c6480`
- canonical_sha256: `af545b09aec98e3b5569da326c5dbfe3b1f765502d434973afc364db683004da`
- signature: `v1=5e5bf583198f935858e10a3d826648de0dd51f5ea68036e118833f9681ec65a7`
- signature_get (`GET /mcp?x=1`, empty body): `v1=ed8b3dcb5c323e5f464af2247f92b8de4145adaec3b8070065e722902bf97cd1`
- lease_token: `fsl1.eyJhIjoiZG9ub3ItYWxwaGEiLCJleHAiOjE3OTYzNDMzMDAsImkiOjMsImp0aSI6IjBmMGUwZDBjMGIwYTA5MDgwNzA2MDUwNDAzMDIwMTAwIiwicCI6NSwidCI6MTIsInYiOjF9.yiIOzGDlDZ41TgA_kHCWXxuYkpESArZI2Kezafq6I5E`
- rate (t:verdict:retry_after:tokens_after): `1000:allow:0:2 1000:allow:0:1 1000:allow:0:0 1000:deny:10:0 1005:deny:5:0 1010:allow:0:0 1035:allow:0:1 1035:allow:0:0 1035:deny:5:0 1036:deny:4:0`
Rejection vectors (self-test): ts ±300 OK / ±301 `SIGNATURE_EXPIRED`; resend → `REPLAY_DETECTED`; body/path/method tamper → `SIGNATURE_INVALID`; unknown agent → `SIGNATURE_INVALID`; uppercase hex, leading-zero ts, 3-of-4 headers → `SIGNATURE_MALFORMED`; lease now=exp-1 OK, now=exp `LEASE_EXPIRED`, i=4 or rotated jti `LEASE_SUPERSEDED`, other agent/task `LEASE_MISMATCH`, MAC tamper or foreign key `LEASE_INVALID`, empty `LEASE_REQUIRED`; envelope with other agent/epoch or 1-char tamper → open fails.

## 12. Acceptance matrix (`acceptance/v0.5/`; deterministic: test mode clock, fixed key file, no sleeps > 0 except D08/X05 thread joins)
Files: `conftest.py contract.py support.py fed_ref.py federation_api.json steering_api.json SPEC.md test_a_invites.py test_b_signing.py test_c_leases.py test_d_rate_revocation.py test_e_http_hardening.py test_f_compat.py test_x_adversarial.py MANIFEST.sha256`.
### A — invites & enrollment
- A01 `POST /steer/invites` defaults → 200; `invite_token` matches regex; `max_uses=1`; `expires_at=now+86400`; status `active`; DB `token_digest == fed_ref.invite_digest(M, token)`; no DB cell contains the plaintext token.
- A02 `GET /steer/invites` / `list_invites` entries have exactly `INVITE_PUBLIC` keys and never contain `invite_token` or `token_digest` values; `include_inactive=1` adds revoked/expired/exhausted rows with correct `status`.
- A03 invite routes: no/wrong bearer → 401 `UNAUTHORIZED`; foreign Origin → 403 `CSRF_ORIGIN`; mode off → 409 `FEDERATION_DISABLED`.
- A04 each invalid param (expires 0, 2592001, "60", true; max_uses 0, 1001; initial_tier tier2, x; unknown quota key; negative cap; capabilities non-list; bad agent_id) → 400 `FED_PARAM_INVALID`, zero rows, zero events.
- A05 `POST /api/enroll` → 200 with exactly `ENROLL_KEYS`; `donor_secret` 64 lowercase hex; `secret_epoch=1`; `donors.secret_sha256 == sha256(donor_secret)`; `fed_ref.open_env(M, agent, 1, secret_enc) == bytes.fromhex(donor_secret)`; full DB dump contains no `donor_secret`.
- A06 single-use: second enroll with same token → 403 `INVITE_EXHAUSTED`; `uses=1`.
- A07 `max_uses=3`: 3 succeed, 4th `INVITE_EXHAUSTED`; 8 concurrent enroll threads on a fresh `max_uses=3` invite → exactly 3 successes, `uses=3`.
- A08 expiry: at `expires_at-1` enroll OK; second invite at exactly `expires_at` → `INVITE_EXPIRED`.
- A09 revoke: `/steer/invites/{id}/revoke` → status `revoked`; enroll → `INVITE_REVOKED`; repeat revoke idempotent (same `revoked_at`, one event); unknown id → 404 `INVITE_INVALID`.
- A10 random well-formed token and malformed token → 403 `INVITE_INVALID` with byte-identical bodies.
- A11 enroll `agent_id` of an existing v0.3 donor with unbound invite → 409 `DUPLICATE`; `uses` stays 0 (rollback).
- A12 bound invite: other agent → `INVITE_INVALID`; bound to a revoked donor → `reenrolled`, epoch 2, new secret; old-secret signature → `SIGNATURE_INVALID`, new → accepted; status `active`; agent's nonces cleared.
- A13 template: `initial_tier=tier1` + quota `{call_cap:5,rate_per_min:2,rate_burst:4,rate_interval_s:15}` + capabilities [spec,review] with request [review,code] → donor tier1, `tier_source='steward'`, pin `source_ref='invite:<id>'`, `tier_history.reason='invite_set'`, caps `["review"]`, `call_cap=5`, `rate_per_min=2`, bucket params 4/15.
- A14 MCP `enroll_donor` (optional mode) parity with HTTP; absent in mode off; enrollment adds 0 `audit_log`, 0 `ledger` rows and exactly 1 `enrolled` event with payload keys `{agent_id,invite_id,secret_epoch,tier}`.
### B — signing & replay
- B01 `fed_ref.golden()` equals `contract.GOLDEN` (all §11 values) and `fed_ref.self_test()==[]`.
- B02 mode required: unsigned `initialize` → 401 `SIGNATURE_REQUIRED`; signed (`FsSigner`) initialize + tools/list → 55 tools.
- B03 signed `claim_task` via real MCP client succeeds; one `federation_nonces` row per HTTP request.
- B04 skew: ts now±300 accepted, now±301 → 401 `SIGNATURE_EXPIRED`; `FORGESWARM_FED_SKEW_SECONDS=60` → ±61 rejected.
- B05 byte-identical resend → 401 `REPLAY_DETECTED`; one `replay_rejected` event; task state unchanged.
- B06 tamper each of body (1 byte), path, query, method, `X-FS-Agent`, ts, nonce (valid formats) → 401 `SIGNATURE_INVALID`.
- B07 malformed: uppercase hex, missing `v1=`, 31-hex nonce, leading-zero ts, agent with space, 3 of 4 headers → 400 `SIGNATURE_MALFORMED`.
- B08 unknown agent and v0.3 local donor (no federation row) → 401 `SIGNATURE_INVALID`, bodies identical to bad-MAC case.
- B09 donor-a signs `claim_task(agent_id="donor-b")` → `AGENT_MISMATCH` + `agent_mismatch` event; `save_context` with `agent_id=""` stores `author="donor-a"`.
- B10 optional mode: full v0.4 unsigned flow on non-federated project passes; unsigned call with an enrolled donor's `agent_id` → `SIGNATURE_REQUIRED`.
- B11 optional + `/steer/federation {federation_required:1}` → unsigned attributed calls on that project `SIGNATURE_REQUIRED`; public reads OK; other projects unaffected; event `project_federation_set`.
- B12 required mode: steward Bearer on `/mcp` → all 55 tools callable; wrong bearer → 401 `UNAUTHORIZED`; Bearer + `X-FS-*` → 400 `SIGNATURE_MALFORMED`.
- B13 nonce pruning: after advance `2*SKEW+1`, next signed request deletes rows with `ts < now-600`; a pruned nonce reused with fresh ts is accepted.
- B14 signed `cast_vote`/`start_probe` with `secret=""` accepted when principal==agent_id; mismatched → `AGENT_MISMATCH`; unsigned with correct v0.3 secret for enrolled donor → `SIGNATURE_REQUIRED`.
### C — leases
- C01 federated project `claim_task` returns `lease_token` (regex); decoded payload keys `{v,p,t,a,i,exp,jti}`; `i==tasks.lease_iteration`, `exp==unix(lease_expires_at)`, `jti==tasks.lease_jti`; `fed_ref.verify_lease` → OK.
- C02 `claim_next_task` (calibrated donor) returns a valid `lease_token` identically.
- C03 `submit_for_review` without token → `LEASE_REQUIRED`; garbage → `LEASE_INVALID`; valid → `in_review`.
- C04 `update_task` renewal returns new token (new jti/exp, same i); old token on submit → `LEASE_SUPERSEDED`.
- C05 advance to `exp` → `LEASE_EXPIRED` (boundary inclusive).
- C06 `lease_iteration` deltas: claim +1, expiry release +1, reclaim +1, submit_for_review +1, request_changes re-grant +1, reopen_slice +1, revoke release +1, `claimed↔in_progress` +0; `lease_jti` NULL after each bump.
- C07 token T1 then `get_lease` → T2; T1 → `LEASE_SUPERSEDED`; after steward `reopen_slice` + donor-b claim, donor-a's unexpired token → `LEASE_SUPERSEDED`.
- C08 donor-b (own principal, `agent_id=donor-b`) presents donor-a's valid token → `LEASE_MISMATCH`; with `agent_id=donor-a` → `AGENT_MISMATCH`.
- C09 token for task 12 used on task 13 → `LEASE_MISMATCH`.
- C10 after `request_changes`, author `get_lease` → fresh token with bumped i; non-holder `get_lease` → `LEASE_MISMATCH`.
- C11 `run_checks` and `complete_task` in lease context → `LEASE_REQUIRED` without token; v0.4 behavior with valid token.
- C12 optional mode, non-federated project, local unsigned agent: `claim_task` returns `"lease_token": null`; `submit_for_review` ignores `lease_token`; v0.4 results exact.
### D — rate limiting, revocation, events
- D01 `/steer/donor-rate {rate_burst:3,rate_interval_s:10}`; signed requests at the §11 clock times reproduce the golden sequence; denials → 429 `RATE_LIMITED`, `Retry-After` header == body `retry_after`.
- D02 defaults 60/1 apply without override; env `FORGESWARM_FED_RATE_BURST=2`, `FORGESWARM_FED_RATE_INTERVAL_S=5` change them; `/steer/donor-rate` null clears override.
- D03 rate-limited request: tool not executed, nonce consumed (resend → `REPLAY_DETECTED`); steward principal never limited.
- D04 5 consecutive denials → 1 `rate_limited` event; allow then deny → 2nd event.
- D05 enroll limiter: 10 failed enrolls OK (`INVITE_INVALID`), 11th → 429 `RATE_LIMITED`; successes do not debit; after advance 6 s one more failure allowed.
- D06 `/steer/donor-revoke`: donor's claimed/in_progress tasks → open, `claimed_by` NULL, `lease_iteration`+1; open probes → expired; response keys exact; +0 `audit_log`, `ledger`, `role_events` rows.
- D07 after revoke: valid signature → 403 `DONOR_REVOKED`; bad signature by revoked agent → 401 `SIGNATURE_INVALID`.
- D08 20 threads issuing signed `update_task`/`save_context` while revoke runs → after revoke returns, no task `claimed_by` donor and no context/submission row by donor with `updated_at`/`created_at` after the revoke event `created_at`.
- D09 quarantine: leases released, attributed tools `DONOR_QUARANTINED`, public reads OK; `/steer/donor-restore` → active and can claim; restore on revoked → 409 `DONOR_REVOKED`.
- D10 revoke/restore/rate on v0.3-only donor → 404 `DONOR_NOT_FEDERATED`; unknown agent → 404 `AGENT_UNKNOWN`; second revoke → 409 `DONOR_REVOKED`.
- D11 scripted flow event kinds exact: `[invite_created, enrolled, project_federation_set, donor_rate_set, rate_limited, replay_rejected, lease_rejected, agent_mismatch, donor_quarantined, donor_restored, donor_revoked, invite_revoked]`; `verify_federation_log.valid==true`; head == oracle chain recompute; `/steer/federation/events` requires bearer.
- D12 `UPDATE`/`DELETE` on `federation_events` abort `immutable`; on a copied DB with altered payload (triggers dropped) verify → `valid=false`, correct `first_bad_seq`.
- D13 isolation: same v0.3-shaped flow with and without interleaved federation ops yields identical `audit_log` kinds and `ledger` rows.
- D14 no event payload contains any donor secret, invite token, `token_digest`, `secret_enc`, steer token or master key hex.
### E — HTTP hardening & console
- E01 mode off, no hardening env: `Host: evil.example` on `GET /` → 200 (v0.4); `/api/federation.mode=="off"`; `/healthz` 200.
- E02 `FORGESWARM_ALLOWED_HOSTS=hub.example.org`: `Host: hub.example.org:443` OK; `Host: 127.0.0.1:<port>` → 421 `HOST_NOT_ALLOWED` JSON on `/`, `/api/state`, `/mcp`, `/steer/pause`.
- E03 mode optional, allowlist unset → default loopback list (any port); `Host: evil.example` → 421.
- E04 foreign Origin → 403 `CSRF_ORIGIN` on `/mcp`, `/api/enroll`, `/api/federation`; `FORGESWARM_ALLOWED_ORIGINS=https://console.example.org` → allowed with ACAO echo + `Vary: Origin`, never `*`, never `Access-Control-Allow-Credentials`.
- E05 preflight from allowlisted origin → 204 with exact §7 headers; foreign → 403 `CSRF_ORIGIN`; allowlist containing `*` → exit 2 `CONFIG_INVALID`.
- E06 `REQUIRE_HTTPS=1`, no trust proxy: plain http → 403 `HTTPS_REQUIRED` (except `/healthz`); `X-Forwarded-Proto: https` from untrusted peer ignored.
- E07 `REQUIRE_HTTPS=1`, `TRUST_PROXY=127.0.0.1/32`: XFP `https` allowed + HSTS header; XFP `http` → 403; XFP `https, http` allowed.
- E08 `/api/federation` key set == `FED_STATE_KEYS`; counts match after scripted flow; foreign Origin → 403.
- E09 `/readyz` → 200 shape in off and optional modes; after `/steer/_test/fail-ready {"fail":true}` → 503 `NOT_READY`.
- E10 `GET /` contains `federation-panel` + 6 `fed-*` testids; CSP format identical to v0.4; no `innerHTML|outerHTML|insertAdjacentHTML|document.write`; no `http://`/`https://`.
- E11 hygiene sweep: after full flow, `/`, `/api/state`, `/api/routing`, `/api/federation`, `/steer/invites`, `/steer/federation/events`, every collected error body and hub stdout/stderr contain none of the secrets listed in §7.
- E12 `/api/state` == `{"ok",*STATE_KEYS}` and `/api/routing` top keys == v0.4 `ROUTING_TOP_KEYS` in off/optional/required.
- E13 required mode: unsigned `PUT`/`GET /artifacts/{sha}` → 401 `SIGNATURE_REQUIRED`; signed or steward → v0.3 behavior.
- E14 signed-scope POST of 4194305 bytes → 413 `BODY_TOO_LARGE`; zero nonce rows added.
### F — compatibility
- F01 `tests/`, `acceptance/v0.2/`, `acceptance/v0.3/`, `acceptance/v0.4/` pass unmodified in subprocesses with all v0.5 env vars popped.
- F02 frozen `MANIFEST.sha256` files verify; `git diff b57a01c -- tests acceptance/v0.2 acceptance/v0.3 acceptance/v0.4` empty.
- F03 mode off: tool list == `V03_TOOLS+V04_TOOLS` (46) with v0.4 schemas; optional/required: + `V05_TOOLS` (9) with §9 schemas; only the 4 lease-enforced tools gain `lease_token`.
- F04 a DB created by b57a01c opens under v0.5: new tables present; `federation_required=0`, `lease_iteration=0`, `lease_jti` NULL; all prior row counts unchanged; `integrity_check=ok`; reopen idempotent.
- F05 mode off: new steward routes → 409 `FEDERATION_DISABLED` after bearer check; `/api/enroll` 409; `X-FS-*`/`Authorization` on `/mcp` ignored; zero `federation_*` rows after a v0.4 flow.
- F06 v0.4 claim/expire/review cycle: `tasks` rows identical to v0.4 except `lease_iteration`/`lease_jti`.
- F07 startup: required without key → exit 2 `FEDERATION_KEY_MISSING`; key wrong length/non-hex or mode 0644 (POSIX) → `CONFIG_INVALID`; stdio + optional → `CONFIG_INVALID`; mode `on` → `CONFIG_INVALID`.
- F08 `pyproject.toml` dependencies == `["mcp>=1.10.0,<2","pydantic>=2.7"]`; no `import cryptography`/`from cryptography` under `src/`.
### X — adversarial
- X01 static audit: federation module compares signatures, lease MACs, envelope tags, bearer with `hmac.compare_digest`; no `==`/`!=` on names matching `sig|mac|tag|digest`.
- X02 valid signed `/mcp` request replayed to `/artifacts/<sha>` → `SIGNATURE_INVALID`; replay after hub restart → `REPLAY_DETECTED` (nonces persisted).
- X03 1000 unique signed requests in-window → 1000 nonce rows; after advance `2*SKEW+1` and one request → 1 row.
- X04 revoked donor: enroll same id with unbound invite → `DUPLICATE`; anonymous `register_donor` same id (optional) → `DUPLICATE`; unsigned call with its `agent_id` → `SIGNATURE_REQUIRED`.
- X05 nonce rotation does not bypass the bucket; `Donor-Alpha` vs `donor-alpha` → `SIGNATURE_INVALID`; 50 concurrent signed requests with burst 5, interval 3600 → exactly 5 allowed.
- X06 lease forged with other master key, extra payload key, `"v":2` (re-MACed with correct key), empty MAC segment → `LEASE_INVALID`.
- X07 `INVITE_INVALID` body for unknown token byte-identical to bound-agent mismatch.
- X08 flip one byte of `secret_enc` → signed requests 401 `SIGNATURE_INVALID` (never 500); swap `secret_enc` between two donors → `SIGNATURE_INVALID` (AAD).
- X09 `Host: 127.0.0.1.evil.example:<port>` → 421; `Host: [::1]:<port>` accepted by default list.
- X10 `X-Forwarded-Proto: https` with `TRUST_PROXY=10.0.0.0/8` from peer 127.0.0.1 → ignored → 403 `HTTPS_REQUIRED`.
- X11 signed donor-a with `agent_id=" donor-a"` → `AGENT_MISMATCH` (no strip before comparison).
- X12 donor principal → `create_invite`, `revoke_donor`, `register_donor`, `create_project` → `UNAUTHORIZED`; `register_agent` for own id leaves `donors` caps unchanged.
Totals: A14 + B14 + C12 + D14 + E14 + F8 + X12 = 88 tests.

## 13. Edge-case cross-map
Replay → B05,B13,D03,X02,X03; timing → X01; cross-donor spoofing → B09,C08,C09,X11; revocation bypass → D06–D10,X04; rate-limit bypass → D01–D05,X05; lease forgery/staleness → C03–C10,X06; key-at-rest → A05,X08; enumeration → A10,B08,X07; Host/Origin/proxy → E02–E07,X09,X10; secret leakage → D14,E11; compat → F01–F08,E12.

## 14. Non-goals (explicit)
No mTLS or TLS termination in the hub (reverse proxy); no multi-process hub (RW lock is in-process); no per-IP limiting; no public-key signatures; no secret rotation without re-enrollment; no change to v0.3 vote/proposal semantics; no federation of stdio transport; no automatic tier from federation status.

## 15. Policy calls for reviewer to lock
P1 Enrollment writes no `audit_log` row (only `federation_events`) — alternative: append v0.3 `donor_registered` for electorate visibility. P2 Revocation is terminal per secret; re-entry only via steward invite bound to the same `agent_id`. P3 Invites cap `initial_tier` at `tier1`. P4 Stdlib HMAC-CTR+HMAC AEAD vs `cryptography` AES-GCM (would add a declared dep). P5 In `required` mode `GET /`, `/api/state`, `/api/routing`, `/api/federation` stay public reads (remote deployments may want steward-only). P6 Steward bearer on `/mcp` is a full principal (any `agent_id`). P7 Hardening off by default in mode `off` (frozen `Host: testserver`). P8 Rate cost 1 per HTTP request (MCP init/notifications count; 30 s `claim_next_task` leases cost renewals). P9 Lease context includes enrolled donors on non-federated projects. P10 Test-only `/steer/_test/fail-ready`. P11 Global `enroll` failure bucket (10/min) lets an attacker stall enrollment — accept vs per-IP (non-deterministic behind proxies). P12 Single-process assumption for revocation atomicity.

## 16. Live v0.4 observations flagged
O1 custom routes have no Host check even on loopback. O2 `PUT /artifacts/{sha}` unauthenticated write. O3 non-loopback bind disables FastMCP DNS-rebinding protection. O4 `claim_task` strips `agent_id` (spoof surface → X11). O5 v0.4 `test_f04` pins tool list + schemas → conditional registration is mandatory. O6 `/api/state` key set pinned → federation status only on `/api/federation`. O7 frozen supports copy `os.environ` → CI must not export v0.5 vars. O8 `cryptography` installed but undeclared. O9 `claim_next_task` 30 s default lease vs remote latency → donors must renew via signed `update_task` (rate cost).
