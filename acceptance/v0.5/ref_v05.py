#!/usr/bin/env python3
"""ForgeSwarm v0.5 reference oracle (stdlib only, deterministic).

Mirrors spec/v0.5 §3.1-§3.3, §4.2-§4.3, §5.1-§5.3, §6.1 and §11 byte-for-byte. The hub must not import this file;
acceptance/v0.5/fed_ref.py is a verbatim copy locked by MANIFEST.sha256.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re

SIG_SCHEME = "FS-HMAC-SHA256-v1"
SKEW_SECONDS = 300
NONCE_RETENTION_SECONDS = 2 * SKEW_SECONDS
HKDF_SALT = b"forgeswarm/v0.5"
INFO_ENC = b"donor-secret-enc"
INFO_MAC = b"donor-secret-mac"
INFO_LEASE = b"lease-sign"
INFO_INVITE = b"invite-digest"
ENV_PREFIX = "fsenc1."
LEASE_PREFIX = "fsl1."
INVITE_PREFIX = "fsi1_"
RATE_BURST_DEFAULT = 60
RATE_INTERVAL_DEFAULT = 1

AGENT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
NONCE_RE = re.compile(r"^[0-9a-f]{32}$")
TS_RE = re.compile(r"^(0|[1-9][0-9]{0,11})$")
SIG_RE = re.compile(r"^v1=[0-9a-f]{64}$")
INVITE_RE = re.compile(r"^fsi1_[A-Za-z0-9_-]{43}$")
LEASE_RE = re.compile(r"^fsl1\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]{43}$")


def b64u(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def b64u_dec(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def canon_json(obj) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


# ---- §3.1 key derivation (RFC 5869 HKDF-SHA256) ----
def hkdf(master: bytes, info: bytes, length: int = 32) -> bytes:
    prk = hmac.new(HKDF_SALT, master, hashlib.sha256).digest()
    out, block, i = b"", b"", 1
    while len(out) < length:
        block = hmac.new(prk, block + info + bytes([i]), hashlib.sha256).digest()
        out += block
        i += 1
    return out[:length]


def keys(master: bytes) -> dict:
    return {
        "enc": hkdf(master, INFO_ENC),
        "mac": hkdf(master, INFO_MAC),
        "lease": hkdf(master, INFO_LEASE),
        "invite": hkdf(master, INFO_INVITE),
    }


# ---- §3.2 invite tokens ----
def invite_token(raw32: bytes) -> str:
    assert len(raw32) == 32
    return INVITE_PREFIX + b64u(raw32)


def invite_digest(master: bytes, token: str) -> str:
    return hmac.new(keys(master)["invite"], token.encode("ascii"), hashlib.sha256).hexdigest()


# ---- §3.3 donor secret envelope (stdlib AEAD: HMAC-SHA256-CTR + encrypt-then-MAC) ----
def _keystream(enc_key: bytes, nonce: bytes, n: int) -> bytes:
    out, i = b"", 0
    while len(out) < n:
        out += hmac.new(enc_key, nonce + i.to_bytes(4, "big"), hashlib.sha256).digest()
        i += 1
    return out[:n]


def _aad(agent_id: str, epoch: int) -> bytes:
    return b"donor:" + agent_id.encode("ascii") + b":" + str(epoch).encode("ascii")


def seal(master: bytes, agent_id: str, epoch: int, secret: bytes, nonce: bytes) -> str:
    assert len(nonce) == 16
    k = keys(master)
    ct = bytes(a ^ b for a, b in zip(secret, _keystream(k["enc"], nonce, len(secret))))
    tag = hmac.new(k["mac"], b"FSENC1" + _aad(agent_id, epoch) + nonce + ct, hashlib.sha256).digest()
    return ENV_PREFIX + b64u(nonce + ct + tag)


def open_env(master: bytes, agent_id: str, epoch: int, env: str) -> bytes:
    if not env.startswith(ENV_PREFIX):
        raise ValueError("SIGNATURE_INVALID")
    raw = b64u_dec(env[len(ENV_PREFIX):])
    if len(raw) < 16 + 32:
        raise ValueError("SIGNATURE_INVALID")
    nonce, ct, tag = raw[:16], raw[16:-32], raw[-32:]
    k = keys(master)
    want = hmac.new(k["mac"], b"FSENC1" + _aad(agent_id, epoch) + nonce + ct, hashlib.sha256).digest()
    if not hmac.compare_digest(tag, want):
        raise ValueError("SIGNATURE_INVALID")
    return bytes(a ^ b for a, b in zip(ct, _keystream(k["enc"], nonce, len(ct))))


# ---- §4 canonical request signing ----
def canonical(method: str, path_with_query: str, agent_id: str, ts: int, nonce: str, body: bytes) -> bytes:
    return "\n".join([
        SIG_SCHEME, method.upper(), path_with_query, agent_id, str(ts), nonce,
        hashlib.sha256(body).hexdigest(),
    ]).encode("ascii")


def sign(secret: bytes, method, path_with_query, agent_id, ts, nonce, body) -> str:
    mac = hmac.new(secret, canonical(method, path_with_query, agent_id, ts, nonce, body), hashlib.sha256)
    return "v1=" + mac.hexdigest()


def verify_request(secret: bytes, headers: dict, method, path_with_query, body, now: int,
                   seen: set, skew: int = SKEW_SECONDS) -> str:
    """Returns 'OK' or the canonical error code. Order is normative (spec §4.3)."""
    a, t, n, s = (headers.get(h) for h in ("X-FS-Agent", "X-FS-Timestamp", "X-FS-Nonce", "X-FS-Signature"))
    if a is None and t is None and n is None and s is None:
        return "SIGNATURE_REQUIRED"
    if None in (a, t, n, s) or not AGENT_RE.match(a) or not TS_RE.match(t) or not NONCE_RE.match(n) or not SIG_RE.match(s):
        return "SIGNATURE_MALFORMED"
    if abs(now - int(t)) > skew:
        return "SIGNATURE_EXPIRED"
    if secret is None:
        return "SIGNATURE_INVALID"
    if not hmac.compare_digest(s, sign(secret, method, path_with_query, a, int(t), n, body)):
        return "SIGNATURE_INVALID"
    if (a, n) in seen:
        return "REPLAY_DETECTED"
    seen.add((a, n))
    return "OK"


def prune_cutoff(now: int, skew: int = SKEW_SECONDS) -> int:
    """DELETE FROM federation_nonces WHERE ts < cutoff."""
    return now - 2 * skew


# ---- §5 signed task leases ----
def lease_payload(project_id, task_id, agent_id, iteration, exp, jti) -> dict:
    return {"v": 1, "p": project_id, "t": task_id, "a": agent_id, "i": iteration, "exp": exp, "jti": jti}


def mint_lease(master: bytes, payload: dict) -> str:
    head = LEASE_PREFIX + b64u(canon_json(payload).encode("ascii"))
    mac = hmac.new(keys(master)["lease"], head.encode("ascii"), hashlib.sha256).digest()
    return head + "." + b64u(mac)


def verify_lease(master: bytes, token: str, *, project_id, task_id, identity, row_iteration, row_jti, now) -> str:
    """Returns 'OK' or code. Order is normative (spec §5.3)."""
    if not token:
        return "LEASE_REQUIRED"
    if not isinstance(token, str) or not LEASE_RE.match(token):
        return "LEASE_INVALID"
    head, mac = token.rsplit(".", 1)
    want = b64u(hmac.new(keys(master)["lease"], head.encode("ascii"), hashlib.sha256).digest())
    if not hmac.compare_digest(mac, want):
        return "LEASE_INVALID"
    try:
        p = json.loads(b64u_dec(head[len(LEASE_PREFIX):]))
    except Exception:
        return "LEASE_INVALID"
    if not isinstance(p, dict) or p.get("v") != 1 or set(p) != {"v", "p", "t", "a", "i", "exp", "jti"}:
        return "LEASE_INVALID"
    if p["p"] != project_id or p["t"] != task_id or p["a"] != identity:
        return "LEASE_MISMATCH"
    if now >= p["exp"]:
        return "LEASE_EXPIRED"
    if p["i"] != row_iteration or p["jti"] != row_jti:
        return "LEASE_SUPERSEDED"
    return "OK"


# ---- §6.1 deterministic integer token bucket ----
def bucket_step(state, now: int, burst: int, interval: int):
    """state=(tokens,last) or None. Returns (allowed, retry_after, new_state)."""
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


# ---- golden inputs (spec §11) ----
G_MASTER = hashlib.sha256(b"forgeswarm-v0.5-golden-master").digest()
G_SECRET = bytes(range(32))
G_AGENT = "donor-alpha"
G_EPOCH = 1
G_ENV_NONCE = bytes([0xA5]) * 16
G_INVITE_RAW = bytes([0x11]) * 32
G_TS = 1796342400
G_NONCE = "00112233445566778899aabbccddeeff"
G_BODY = (b'{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"claim_next_task",'
          b'"arguments":{"agent_id":"donor-alpha","project_id":5}}}')
G_LEASE = lease_payload(5, 12, "donor-alpha", 3, 1796343300, "0f0e0d0c0b0a09080706050403020100")
G_RATE = (3, 10, [1000, 1000, 1000, 1000, 1005, 1010, 1035, 1035, 1035, 1036])


def golden() -> dict:
    k = keys(G_MASTER)
    env = seal(G_MASTER, G_AGENT, G_EPOCH, G_SECRET, G_ENV_NONCE)
    tok = invite_token(G_INVITE_RAW)
    canon = canonical("POST", "/mcp", G_AGENT, G_TS, G_NONCE, G_BODY)
    sig = sign(G_SECRET, "POST", "/mcp", G_AGENT, G_TS, G_NONCE, G_BODY)
    sig_get = sign(G_SECRET, "GET", "/mcp?x=1", G_AGENT, G_TS, G_NONCE, b"")
    lease = mint_lease(G_MASTER, G_LEASE)
    burst, interval, times = G_RATE
    st, rate = None, []
    for t in times:
        ok, ra, st = bucket_step(st, t, burst, interval)
        rate.append(f"{t}:{'allow' if ok else 'deny'}:{ra}:{st[0]}")
    return {
        "master_hex": G_MASTER.hex(),
        "k_enc": k["enc"].hex(), "k_mac": k["mac"].hex(), "k_lease": k["lease"].hex(), "k_invite": k["invite"].hex(),
        "invite_token": tok, "invite_digest": invite_digest(G_MASTER, tok),
        "secret_hex": G_SECRET.hex(), "secret_sha256": hashlib.sha256(G_SECRET.hex().encode()).hexdigest(),
        "envelope": env,
        "body_sha256": hashlib.sha256(G_BODY).hexdigest(),
        "canonical_sha256": hashlib.sha256(canon).hexdigest(),
        "signature": sig, "signature_get": sig_get,
        "lease_token": lease,
        "rate": rate,
    }


def self_test() -> list[str]:
    g, fails = golden(), []
    def ok(c, m):
        if not c:
            fails.append(m)
    ok(open_env(G_MASTER, G_AGENT, G_EPOCH, g["envelope"]) == G_SECRET, "envelope roundtrip")
    for bad_agent, bad_epoch in (("donor-beta", 1), (G_AGENT, 2)):
        try:
            open_env(G_MASTER, bad_agent, bad_epoch, g["envelope"])
            ok(False, "aad bind")
        except ValueError:
            pass
    tam = g["envelope"][:-2] + ("A" if g["envelope"][-2] != "A" else "B") + g["envelope"][-1]
    try:
        open_env(G_MASTER, G_AGENT, G_EPOCH, tam)
        ok(False, "envelope tamper")
    except ValueError:
        pass
    h = {"X-FS-Agent": G_AGENT, "X-FS-Timestamp": str(G_TS), "X-FS-Nonce": G_NONCE, "X-FS-Signature": g["signature"]}
    seen = set()
    ok(verify_request(G_SECRET, h, "POST", "/mcp", G_BODY, G_TS + 300, seen) == "OK", "sig ok @+300")
    ok(verify_request(G_SECRET, h, "POST", "/mcp", G_BODY, G_TS + 300, seen) == "REPLAY_DETECTED", "replay")
    ok(verify_request(G_SECRET, h, "POST", "/mcp", G_BODY, G_TS + 301, set()) == "SIGNATURE_EXPIRED", "skew +301")
    ok(verify_request(G_SECRET, h, "POST", "/mcp", G_BODY, G_TS - 301, set()) == "SIGNATURE_EXPIRED", "skew -301")
    ok(verify_request(G_SECRET, h, "POST", "/mcp", G_BODY + b" ", G_TS, set()) == "SIGNATURE_INVALID", "body tamper")
    ok(verify_request(G_SECRET, h, "POST", "/mcp?a=1", G_BODY, G_TS, set()) == "SIGNATURE_INVALID", "path tamper")
    ok(verify_request(G_SECRET, h, "PUT", "/mcp", G_BODY, G_TS, set()) == "SIGNATURE_INVALID", "method tamper")
    ok(verify_request(None, h, "POST", "/mcp", G_BODY, G_TS, set()) == "SIGNATURE_INVALID", "unknown agent")
    ok(verify_request(G_SECRET, {}, "POST", "/mcp", G_BODY, G_TS, set()) == "SIGNATURE_REQUIRED", "missing")
    ok(verify_request(G_SECRET, dict(h, **{"X-FS-Signature": g["signature"].upper()}), "POST", "/mcp", G_BODY, G_TS, set()) == "SIGNATURE_MALFORMED", "upper hex")
    ok(verify_request(G_SECRET, dict(h, **{"X-FS-Timestamp": "0" + str(G_TS)}), "POST", "/mcp", G_BODY, G_TS, set()) == "SIGNATURE_MALFORMED", "leading zero ts")
    ok(verify_request(G_SECRET, {k: v for k, v in h.items() if k != "X-FS-Nonce"}, "POST", "/mcp", G_BODY, G_TS, set()) == "SIGNATURE_MALFORMED", "partial headers")
    L = dict(project_id=5, task_id=12, identity="donor-alpha", row_iteration=3, row_jti=G_LEASE["jti"])
    ok(verify_lease(G_MASTER, g["lease_token"], now=1796343299, **L) == "OK", "lease ok")
    ok(verify_lease(G_MASTER, g["lease_token"], now=1796343300, **L) == "LEASE_EXPIRED", "lease exp boundary")
    ok(verify_lease(G_MASTER, g["lease_token"], now=1796343299, **dict(L, row_iteration=4)) == "LEASE_SUPERSEDED", "iteration")
    ok(verify_lease(G_MASTER, g["lease_token"], now=1796343299, **dict(L, row_jti="00" * 16)) == "LEASE_SUPERSEDED", "jti rotate")
    ok(verify_lease(G_MASTER, g["lease_token"], now=1796343299, **dict(L, identity="donor-beta")) == "LEASE_MISMATCH", "cross donor")
    ok(verify_lease(G_MASTER, g["lease_token"], now=1796343299, **dict(L, task_id=13)) == "LEASE_MISMATCH", "cross task")
    ok(verify_lease(G_MASTER, "", now=0, **L) == "LEASE_REQUIRED", "lease missing")
    t = g["lease_token"]
    tt = t[:-1] + ("A" if t[-1] != "A" else "B")
    ok(verify_lease(G_MASTER, tt, now=1796343299, **L) == "LEASE_INVALID", "lease mac tamper")
    forged = mint_lease(G_MASTER[::-1], G_LEASE)
    ok(verify_lease(G_MASTER, forged, now=1796343299, **L) == "LEASE_INVALID", "wrong key")
    ok(re.match(INVITE_RE, g["invite_token"]) is not None, "invite fmt")
    return fails


if __name__ == "__main__":
    f = self_test()
    print(json.dumps(golden(), indent=1))
    print("SELFTEST", "PASS" if not f else "FAIL " + "; ".join(f))
    raise SystemExit(1 if f else 0)
