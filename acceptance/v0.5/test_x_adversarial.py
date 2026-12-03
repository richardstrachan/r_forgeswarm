"""v0.5 acceptance X: adversarial cases (§12, §13)."""

from __future__ import annotations

import asyncio
import re
import threading
from pathlib import Path

import fed_ref
from contract import (
    AGENT_MISMATCH,
    DUPLICATE,
    HTTPS_REQUIRED,
    HOST_NOT_ALLOWED,
    INVITE_INVALID,
    LEASE_INVALID,
    SIGNATURE_INVALID,
    SIGNATURE_REQUIRED,
    UNAUTHORIZED,
)
from support import (
    advance,
    assert_code,
    assert_http_code,
    call,
    count_rows,
    create_invite,
    create_project,
    enroll,
    enroll_ok,
    fetchall,
    http_mcp_session,
    http_request,
    invoke,
    plan_tasks,
    replay,
    repo_root,
    signed_request,
    signer_for,
    start_http_server,
)


def test_x01_comparisons_use_compare_digest() -> None:
    root = repo_root() / "src" / "forgeswarm"
    files = [path for path in root.rglob("*.py") if path.is_file()]
    federation = []
    for path in files:
        text = path.read_text(encoding="utf-8")
        if any(marker in text for marker in ("X-FS-Signature", "fsenc1", "FS-HMAC-SHA256-v1", "fsl1.")):
            federation.append(path)
    assert federation, "federation signing module is missing"
    compared = "\n".join(path.read_text(encoding="utf-8") for path in federation)
    assert compared.count("hmac.compare_digest") >= 3
    bearer = (root / "steering.py").read_text(encoding="utf-8")
    assert "hmac.compare_digest" in bearer
    pattern = re.compile(
        r"(?<![\w.])(\w*(?:sig|mac|tag|digest)\w*)\s*(==|!=)",
        re.IGNORECASE,
    )
    for path in federation:
        for index, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            code = line.split("#", 1)[0]
            match = pattern.search(code)
            assert match is None, f"{path.name}:{index} compares {match.group(0) if match else ''}"


def test_x02_signature_is_bound_to_the_path_and_nonces_persist(tmp_path: Path) -> None:
    db = tmp_path / "swarm.db"
    master = b"\x11" * 32
    with start_http_server(db, mode="required", master=master) as server:
        enrolled = enroll_ok(server, create_invite(server)["invite_token"], "donor-a")
        secret = bytes.fromhex(enrolled["donor_secret"])
        response, headers, body = signed_request(
            server, "POST", "/mcp", secret=secret, agent="donor-a", body=b"{}"
        )
        assert response.status_code != 401
        digest = "ab" * 32
        moved = replay(server, "PUT", f"/artifacts/{digest}", headers, body)
        assert_http_code(moved, 401, SIGNATURE_INVALID)
    with start_http_server(db, mode="required", master=master) as server:
        resent = replay(server, "POST", "/mcp", headers, body)
        assert_http_code(resent, 401, "REPLAY_DETECTED")


def test_x03_nonce_window_collapses_after_retention(tmp_path: Path) -> None:
    db = tmp_path / "swarm.db"
    with start_http_server(db, mode="required") as server:
        enrolled = enroll_ok(server, create_invite(server)["invite_token"], "donor-a")
        secret = bytes.fromhex(enrolled["donor_secret"])
        for _ in range(1000):
            response, _, _ = signed_request(
                server, "POST", "/mcp", secret=secret, agent="donor-a", body=b"{}"
            )
            assert response.status_code != 401
        assert count_rows(db, "federation_nonces") == 1000
        advance(server, 2 * 300 + 1)
        follow, _, _ = signed_request(
            server, "POST", "/mcp", secret=secret, agent="donor-a", body=b"{}"
        )
        assert follow.status_code != 401
        assert count_rows(db, "federation_nonces") == 1


def test_x04_revoked_identity_cannot_be_reused_unbound(tmp_path: Path) -> None:
    asyncio.run(_x04(tmp_path))


async def _x04(tmp_path: Path) -> None:
    with start_http_server(tmp_path / "swarm.db", mode="optional") as server:
        enrolled = enroll_ok(server, create_invite(server)["invite_token"], "donor-a")
        http_request(
            server.base_url,
            "POST",
            "/steer/donor-revoke",
            token=server.token,
            json_body={"agent_id": "donor-a"},
        )
        other = create_invite(server)
        assert_http_code(enroll(server, other["invite_token"], "donor-a"), 409, DUPLICATE)
        async with http_mcp_session(server.mcp_url) as session:
            dup = await invoke(session, "register_donor", agent_id="donor-a")
            assert_code(dup, DUPLICATE)
            blocked = await invoke(session, "claim_task", task_id=1, agent_id="donor-a")
            assert_code(blocked, SIGNATURE_REQUIRED)
        assert enrolled["agent_id"] == "donor-a"


def test_x05_burst_is_not_bypassed_by_new_nonces(tmp_path: Path) -> None:
    db = tmp_path / "swarm.db"
    with start_http_server(db, mode="required") as server:
        enrolled = enroll_ok(server, create_invite(server)["invite_token"], "donor-a")
        secret = bytes.fromhex(enrolled["donor_secret"])
        spoofed, _, _ = signed_request(
            server, "POST", "/mcp", secret=secret, agent="Donor-Alpha", body=b"{}"
        )
        assert_http_code(spoofed, 401, SIGNATURE_INVALID)
        http_request(
            server.base_url,
            "POST",
            "/steer/donor-rate",
            token=server.token,
            json_body={"agent_id": "donor-a", "rate_burst": 5, "rate_interval_s": 3600},
        )
        results: list[int] = []
        lock = threading.Lock()
        barrier = threading.Barrier(50)

        def worker() -> None:
            barrier.wait()
            response, _, _ = signed_request(
                server, "POST", "/mcp", secret=secret, agent="donor-a", body=b"{}"
            )
            with lock:
                results.append(response.status_code)

        threads = [threading.Thread(target=worker) for _ in range(50)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        assert len(results) == 50
        assert sum(status != 429 for status in results) == 5


def test_x06_forged_leases_are_invalid(tmp_path: Path) -> None:
    asyncio.run(_x06(tmp_path))


async def _x06(tmp_path: Path) -> None:
    db = tmp_path / "swarm.db"
    with start_http_server(db, mode="optional") as server:
        async with http_mcp_session(server.mcp_url) as session:
            project = await create_project(session, "forge")
        http_request(
            server.base_url,
            "POST",
            "/steer/federation",
            token=server.token,
            json_body={"project_id": project["id"], "federation_required": 1},
        )
        enrolled = enroll_ok(server, create_invite(server)["invite_token"], "donor-a")
        secret = bytes.fromhex(enrolled["donor_secret"])
        async with http_mcp_session(
            server.mcp_url, headers={"Authorization": f"Bearer {server.token}"}
        ) as steward:
            created = await plan_tasks(steward, project["id"], [{"title": "slice", "role": "any"}])
        task_id = created[0]["id"]
        async with http_mcp_session(server.mcp_url, signer=signer_for(server, secret, "donor-a")) as session:
            claimed = await call(session, "claim_task", task_id=task_id, agent_id="donor-a")
            row = fetchall(db, "SELECT lease_iteration, lease_jti, lease_expires_at FROM tasks")[0]
            from support import iso_unix

            payload = {
                "v": 1,
                "p": project["id"],
                "t": task_id,
                "a": "donor-a",
                "i": row["lease_iteration"],
                "exp": iso_unix(row["lease_expires_at"]),
                "jti": row["lease_jti"],
            }
            foreign = fed_ref.mint_lease(b"\x99" * 32, payload)
            extra = dict(payload)
            extra["x"] = 1
            extra_token = fed_ref.mint_lease(server.master, extra)
            versioned = dict(payload)
            versioned["v"] = 2
            version_token = fed_ref.mint_lease(server.master, versioned)
            empty_mac = claimed["lease_token"].rsplit(".", 1)[0] + "."
            for token in (foreign, extra_token, version_token, empty_mac):
                blocked = await invoke(
                    session,
                    "update_task",
                    task_id=task_id,
                    agent_id="donor-a",
                    lease_token=token,
                )
                assert_code(blocked, LEASE_INVALID)


def test_x07_bound_mismatch_matches_unknown_token(tmp_path: Path) -> None:
    with start_http_server(tmp_path / "swarm.db", mode="optional") as server:
        bound = create_invite(server, {"agent_id": "donor-a"})
        unknown = enroll(server, fed_ref.invite_token(b"\x22" * 32), "donor-a")
        mismatch = enroll(server, bound["invite_token"], "donor-b")
        assert_http_code(unknown, 403, INVITE_INVALID)
        assert_http_code(mismatch, 403, INVITE_INVALID)
        assert unknown.content == mismatch.content


def test_x08_envelope_tamper_and_swap_fail_closed(tmp_path: Path) -> None:
    db = tmp_path / "swarm.db"
    with start_http_server(db, mode="required") as server:
        alpha = enroll_ok(server, create_invite(server)["invite_token"], "donor-a")
        beta = enroll_ok(server, create_invite(server)["invite_token"], "donor-b")
        secret = bytes.fromhex(alpha["donor_secret"])
        enc = fetchall(db, "SELECT secret_enc FROM donor_federation WHERE agent_id=?", ("donor-a",))[0]["secret_enc"]
        flipped = enc[:-1] + ("A" if enc[-1] != "A" else "B")
        conn = __import__("sqlite3").connect(db)
        conn.execute("UPDATE donor_federation SET secret_enc=? WHERE agent_id=?", (flipped, "donor-a"))
        conn.commit()
        conn.close()
        bad, _, _ = signed_request(
            server, "POST", "/mcp", secret=secret, agent="donor-a", body=b"{}"
        )
        assert_http_code(bad, 401, SIGNATURE_INVALID)
        assert bad.status_code != 500
        other = fetchall(db, "SELECT secret_enc FROM donor_federation WHERE agent_id=?", ("donor-b",))[0]["secret_enc"]
        conn = __import__("sqlite3").connect(db)
        conn.execute("UPDATE donor_federation SET secret_enc=? WHERE agent_id=?", (other, "donor-a"))
        conn.execute(
            "UPDATE donor_federation SET secret_enc=? WHERE agent_id=?",
            (flipped, "donor-b"),
        )
        conn.commit()
        conn.close()
        swapped, _, _ = signed_request(
            server, "POST", "/mcp", secret=bytes.fromhex(beta["donor_secret"]), agent="donor-a", body=b"{}"
        )
        assert_http_code(swapped, 401, SIGNATURE_INVALID)


def test_x09_host_suffix_is_not_loopback(tmp_path: Path) -> None:
    with start_http_server(tmp_path / "swarm.db", mode="optional") as server:
        evil = http_request(
            server.base_url, "GET", "/", host=f"127.0.0.1.evil.example:{server.port}"
        )
        assert_http_code(evil, 421, HOST_NOT_ALLOWED)
        local = http_request(server.base_url, "GET", "/", host=f"[::1]:{server.port}")
        assert local.status_code == 200


def test_x10_untrusted_peer_cannot_use_a_foreign_proxy_cidr(tmp_path: Path) -> None:
    with start_http_server(
        tmp_path / "swarm.db",
        mode="off",
        extra_env={
            "FORGESWARM_REQUIRE_HTTPS": "1",
            "FORGESWARM_TRUST_PROXY": "10.0.0.0/8",
        },
    ) as server:
        response = http_request(
            server.base_url, "GET", "/", headers={"X-Forwarded-Proto": "https"}
        )
        assert_http_code(response, 403, HTTPS_REQUIRED)


def test_x11_agent_id_is_not_stripped(tmp_path: Path) -> None:
    asyncio.run(_x11(tmp_path))


async def _x11(tmp_path: Path) -> None:
    with start_http_server(tmp_path / "swarm.db", mode="optional") as server:
        async with http_mcp_session(server.mcp_url) as session:
            project = await create_project(session, "strip")
            created = await plan_tasks(session, project["id"], [{"title": "slice", "role": "any"}])
        enrolled = enroll_ok(server, create_invite(server)["invite_token"], "donor-a")
        secret = bytes.fromhex(enrolled["donor_secret"])
        async with http_mcp_session(server.mcp_url, signer=signer_for(server, secret, "donor-a")) as session:
            blocked = await invoke(
                session, "claim_task", task_id=created[0]["id"], agent_id=" donor-a"
            )
            assert_code(blocked, AGENT_MISMATCH)


def test_x12_donors_cannot_administer_the_hub(tmp_path: Path) -> None:
    asyncio.run(_x12(tmp_path))


async def _x12(tmp_path: Path) -> None:
    db = tmp_path / "swarm.db"
    with start_http_server(db, mode="optional") as server:
        enrolled = enroll_ok(server, create_invite(server)["invite_token"], "donor-a")
        secret = bytes.fromhex(enrolled["donor_secret"])
        caps = fetchall(db, "SELECT capabilities FROM donors WHERE agent_id=?", ("donor-a",))[0]["capabilities"]
        async with http_mcp_session(server.mcp_url, signer=signer_for(server, secret, "donor-a")) as session:
            for tool, kwargs in (
                ("create_invite", {}),
                ("revoke_donor", {"agent_id": "donor-a"}),
                ("register_donor", {"agent_id": "donor-b"}),
                ("create_project", {"goal": "nope"}),
            ):
                result = await invoke(session, tool, **kwargs)
                assert_code(result, UNAUTHORIZED)
            await call(session, "register_agent", agent_id="donor-a", capabilities=["extra"])
        assert fetchall(db, "SELECT capabilities FROM donors WHERE agent_id=?", ("donor-a",))[0]["capabilities"] == caps
