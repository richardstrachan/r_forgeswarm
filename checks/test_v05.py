"""Regression checks for ForgeSwarm v0.5 federation primitives."""

from __future__ import annotations

import asyncio
import hashlib
import sys
from pathlib import Path

from forgeswarm.federation import (
    GENESIS_HASH,
    bucket_step,
    derived_keys,
    host_allowed,
    invite_digest,
    mint_lease,
    open_env,
    seal,
    sign,
    verify_lease,
)

_MASTER = hashlib.sha256(b"forgeswarm-v0.5-golden-master").digest()
_SECRET = bytes(range(32))
_BODY = (
    b'{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"claim_next_task",'
    b'"arguments":{"agent_id":"donor-alpha","project_id":5}}}'
)


def test_golden_keys_and_envelope() -> None:
    keys = derived_keys(_MASTER)
    assert _MASTER.hex() == "87c45b2e6bf213766338f877064e521cc5376cd83891c235925fe271504c5c2d"
    assert keys["enc"].hex() == "bb7ebdc8a68310fb8980f21dd9be6c426f39ff04ba36645528ea223a8e227ded"
    assert keys["mac"].hex() == "3be356e9cca989604328f36f8c217ee741b8d51b1c4f5edf0fd5e97758678817"
    assert keys["lease"].hex() == "1c0a28cf13f209a5a5b5c604352e06856f1781b38be0b28c031298b5cd8a7c37"
    assert keys["invite"].hex() == "9c006fa9ead4179142abd4a4169487290014fc9d078c968b1849b49312a37f75"
    token = "fsi1_" + __import__("base64").urlsafe_b64encode(bytes([0x11]) * 32).rstrip(b"=").decode()
    assert token == "fsi1_ERERERERERERERERERERERERERERERERERERERERERE"
    assert invite_digest(_MASTER, token) == (
        "9ef631a3f2c590e9c251035fa61ad9c1494d74e56b0d38eb0a96356388745825"
    )
    envelope = seal(_MASTER, "donor-alpha", 1, _SECRET, bytes([0xA5]) * 16)
    assert envelope == (
        "fsenc1.paWlpaWlpaWlpaWlpaWlpdPeTgNZtuMklpgQJgJfL_T6apS5KGhETXx4B49pEaztsuZnejMk"
        "Op60ahRbi3Rp6yW1PvH49SW35xTLKr2_Dwc"
    )
    assert open_env(_MASTER, "donor-alpha", 1, envelope) == _SECRET
    assert hashlib.sha256(_SECRET.hex().encode()).hexdigest() == (
        "6c86c6aac5fb24bcf5d9939cb7d7d5645ce39418f449e03b262dd4fa14b4b92b"
    )


def test_golden_signature_lease_and_bucket() -> None:
    signature = sign(
        _SECRET, "POST", "/mcp", "donor-alpha", 1796342400, "00112233445566778899aabbccddeeff", _BODY
    )
    assert signature == "v1=5e5bf583198f935858e10a3d826648de0dd51f5ea68036e118833f9681ec65a7"
    signature_get = sign(
        _SECRET, "GET", "/mcp?x=1", "donor-alpha", 1796342400, "00112233445566778899aabbccddeeff", b""
    )
    assert signature_get == "v1=ed8b3dcb5c323e5f464af2247f92b8de4145adaec3b8070065e722902bf97cd1"
    payload = {
        "v": 1,
        "p": 5,
        "t": 12,
        "a": "donor-alpha",
        "i": 3,
        "exp": 1796343300,
        "jti": "0f0e0d0c0b0a09080706050403020100",
    }
    token = mint_lease(_MASTER, payload)
    assert token == (
        "fsl1.eyJhIjoiZG9ub3ItYWxwaGEiLCJleHAiOjE3OTYzNDMzMDAsImkiOjMsImp0aSI6IjBmMGUwZDBj"
        "MGIwYTA5MDgwNzA2MDUwNDAzMDIwMTAwIiwicCI6NSwidCI6MTIsInYiOjF9.yiIOzGDlDZ41TgA_kHCWXxuYkpESArZI2Kezafq6I5E"
    )
    assert verify_lease(
        _MASTER,
        token,
        project_id=5,
        task_id=12,
        identity="donor-alpha",
        row_iteration=3,
        row_jti=payload["jti"],
        now=1796343299,
    ) == "OK"
    state = None
    seen = []
    for stamp in (1000, 1000, 1000, 1000, 1005, 1010, 1035, 1035, 1035, 1036):
        allowed, retry, state = bucket_step(state, stamp, 3, 10)
        seen.append(f"{stamp}:{'allow' if allowed else 'deny'}:{retry}:{state[0]}")
    assert seen == [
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
    ]
    assert len(GENESIS_HASH) == 64


def _acceptance():
    root = Path(__file__).resolve().parents[1] / "acceptance" / "v0.5"
    if str(root) not in sys.path:
        sys.path.insert(0, str(root))
    import support

    return support


def test_host_port_must_be_numeric(tmp_path: Path) -> None:
    allowed = ("hub.example.org",)
    assert host_allowed("hub.example.org:443", allowed)
    assert host_allowed("hub.example.org:65535", allowed)
    assert not host_allowed("hub.example.org:443evil", allowed)
    assert not host_allowed("hub.example.org:0", allowed)
    assert not host_allowed("hub.example.org:65536", allowed)
    assert host_allowed("[::1]:443", ("[::1]",))
    assert not host_allowed("[::1]:443evil", ("[::1]",))
    support = _acceptance()
    with support.start_http_server(
        tmp_path / "swarm.db",
        mode="off",
        extra_env={"FORGESWARM_ALLOWED_HOSTS": "hub.example.org"},
    ) as server:
        denied = support.http_request(
            server.base_url, "GET", "/", host="hub.example.org:443evil"
        )
        support.assert_http_code(denied, 421, "HOST_NOT_ALLOWED")
        accepted = support.http_request(
            server.base_url, "GET", "/", host="hub.example.org:443"
        )
        assert accepted.status_code == 200


def test_padded_agent_id_cannot_impersonate_a_federated_donor(tmp_path: Path) -> None:
    asyncio.run(_padded_agent(tmp_path))


async def _padded_agent(tmp_path: Path) -> None:
    support = _acceptance()
    db = tmp_path / "swarm.db"
    with support.start_http_server(db, mode="optional") as server:
        async with support.http_mcp_session(server.mcp_url) as session:
            project = await support.create_project(session, "plain")
            created = await support.plan_tasks(
                session, project["id"], [{"title": "slice", "role": "any"}]
            )
        support.enroll_ok(server, support.create_invite(server)["invite_token"], "donor-a")
        before = _mutation_snapshot(support, db)
        task_id = created[0]["id"]
        async with support.http_mcp_session(server.mcp_url) as session:
            claimed = await support.invoke(
                session, "claim_task", task_id=task_id, agent_id=" donor-a"
            )
            support.assert_code(claimed, "SIGNATURE_REQUIRED")
            saved = await support.invoke(
                session,
                "save_context",
                project_id=project["id"],
                key="note",
                content="padded",
                agent_id="\tdonor-a\n",
            )
            support.assert_code(saved, "SIGNATURE_REQUIRED")
        task = support.fetchall(db, "SELECT status, claimed_by FROM tasks WHERE id=?", (task_id,))[0]
        assert task["status"] == "open"
        assert task["claimed_by"] is None
        assert _mutation_snapshot(support, db) == before


def _mutation_snapshot(support, db: Path) -> dict:
    ledger = support.fetchall(db, "SELECT COUNT(*) AS n FROM ledger")[0]["n"]
    context = support.fetchall(db, "SELECT COUNT(*) AS n FROM context")[0]["n"]
    donor = support.fetchall(
        db,
        "SELECT calls_used, bytes_used, tokens_used FROM donors WHERE agent_id=?",
        ("donor-a",),
    )[0]
    return {
        "ledger": ledger,
        "context": context,
        "calls_used": donor["calls_used"],
        "bytes_used": donor["bytes_used"],
        "tokens_used": donor["tokens_used"],
    }
