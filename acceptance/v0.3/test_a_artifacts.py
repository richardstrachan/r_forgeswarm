"""v0.3 acceptance A: content-addressed artifacts, refs, and diffs.

Blob bytes are addressed by the server-computed sha256. Promotion is
compare-and-swap. ``release/*`` is a tier2 ref. Binary payloads have no
text diff.
"""

from __future__ import annotations

import asyncio
import hashlib
import sqlite3
from pathlib import Path

from contract import (
    ARTIFACT_BINARY,
    ARTIFACT_NAME,
    ARTIFACT_NOT_FOUND,
    ARTIFACT_SHA_MISMATCH,
    ARTIFACT_TOO_LARGE,
    BLOB_MODE,
    MAX_BLOB_BYTES,
    MAX_NAME_LEN,
    MAX_PROJECT_BYTES,
    REF_CONFLICT,
    REF_INVALID,
    TIER_INSUFFICIENT,
    blob_path,
    ref_is_valid,
    text_diff,
    trigger_names,
)
from support import (
    assert_code,
    assert_http_code,
    b64_decode,
    b64_encode,
    call,
    http_mcp_session,
    http_request,
    start_http_server,
)


def test_put_stores_sha256_blob_readonly(tmp_path: Path):
    asyncio.run(_put_readonly(tmp_path))


async def _put_readonly(tmp_path: Path) -> None:
    db_path = tmp_path / "swarm.db"
    payload = b"alpha\nbeta\n"
    digest = hashlib.sha256(payload).hexdigest()
    with start_http_server(db_path) as server:
        async with http_mcp_session(server.mcp_url) as session:
            project = await call(session, "create_project", goal="blobs", constraints="sha")
            stored = await call(
                session,
                "artifact_put",
                project_id=project["id"],
                name="notes.txt",
                content_b64=b64_encode(payload),
                agent_id="impl-1",
            )
            assert stored["sha256"] == digest
            assert stored["size"] == len(payload)
            assert stored["deduped"] is False
            assert stored["bytes_charged"] == len(payload)
            assert stored["project_bytes"] == len(payload)
            assert stored["max_blob_bytes"] == MAX_BLOB_BYTES
            assert stored["max_project_bytes"] == MAX_PROJECT_BYTES
            assert stored["max_name_len"] == MAX_NAME_LEN
            fetched = await call(session, "artifact_get", sha256=digest)
            assert b64_decode(fetched["content_b64"]) == payload
            listed = await call(session, "artifact_list", project_id=project["id"])
            assert [row["id"] for row in listed] == [stored["id"]]
            assert listed[0]["author"] == "impl-1"
            assert listed[0]["name"] == "notes.txt"
    path = blob_path(db_path, digest)
    assert path.is_file()
    assert path.read_bytes() == payload
    assert path.stat().st_mode & 0o777 == BLOB_MODE


def test_dedup_charges_zero_and_keeps_blob_inode(tmp_path: Path):
    asyncio.run(_dedup(tmp_path))


async def _dedup(tmp_path: Path) -> None:
    db_path = tmp_path / "swarm.db"
    payload = b"same-bytes"
    with start_http_server(db_path) as server:
        async with http_mcp_session(server.mcp_url) as session:
            first_project = await call(session, "create_project", goal="one", constraints="")
            second_project = await call(session, "create_project", goal="two", constraints="")
            first = await call(
                session,
                "artifact_put",
                project_id=first_project["id"],
                name="a.txt",
                content_b64=b64_encode(payload),
                agent_id="impl-1",
            )
            path = blob_path(db_path, first["sha256"])
            before = path.stat()
            second = await call(
                session,
                "artifact_put",
                project_id=first_project["id"],
                name="b.txt",
                content_b64=b64_encode(payload),
                agent_id="impl-1",
            )
            after = path.stat()
            assert second["id"] != first["id"]
            assert second["sha256"] == first["sha256"]
            assert second["deduped"] is True
            assert second["bytes_charged"] == 0
            assert second["project_bytes"] == first["project_bytes"] == len(payload)
            assert after.st_ino == before.st_ino
            assert after.st_mtime_ns == before.st_mtime_ns
            assert after.st_mode == before.st_mode
            other = await call(
                session,
                "artifact_put",
                project_id=second_project["id"],
                name="a.txt",
                content_b64=b64_encode(payload),
                agent_id="impl-2",
            )
            assert other["deduped"] is True
            assert other["bytes_charged"] == len(payload)
            assert other["project_bytes"] == len(payload)
            assert path.stat().st_ino == before.st_ino


def test_rejects_oversize_blob_and_long_name(tmp_path: Path):
    asyncio.run(_limits(tmp_path))


async def _limits(tmp_path: Path) -> None:
    db_path = tmp_path / "swarm.db"
    with start_http_server(db_path) as server:
        async with http_mcp_session(server.mcp_url) as session:
            project = await call(session, "create_project", goal="limits", constraints="")
            project_id = project["id"]
            too_big = await session.call_tool(
                "artifact_put",
                {
                    "project_id": project_id,
                    "name": "big.bin",
                    "content_b64": b64_encode(b"x" * (MAX_BLOB_BYTES + 1)),
                    "agent_id": "impl-1",
                },
            )
            assert_code(too_big, ARTIFACT_TOO_LARGE)
            long_name = await session.call_tool(
                "artifact_put",
                {
                    "project_id": project_id,
                    "name": "n" * (MAX_NAME_LEN + 1),
                    "content_b64": b64_encode(b"ok"),
                    "agent_id": "impl-1",
                },
            )
            assert_code(long_name, ARTIFACT_NAME)
            empty = await session.call_tool(
                "artifact_put",
                {
                    "project_id": project_id,
                    "name": "",
                    "content_b64": b64_encode(b"ok"),
                    "agent_id": "impl-1",
                },
            )
            assert_code(empty, ARTIFACT_NAME)
            exact = await call(
                session,
                "artifact_put",
                project_id=project_id,
                name="n" * MAX_NAME_LEN,
                content_b64=b64_encode(b"x" * MAX_BLOB_BYTES),
                agent_id="impl-1",
            )
            assert exact["size"] == MAX_BLOB_BYTES
            assert exact["bytes_charged"] == MAX_BLOB_BYTES
            listed = await call(session, "artifact_list", project_id=project_id)
            assert [row["name"] for row in listed] == ["n" * MAX_NAME_LEN]


def test_project_bytes_count_distinct_shas_and_echo_caps(tmp_path: Path):
    asyncio.run(_accounting(tmp_path))


async def _accounting(tmp_path: Path) -> None:
    db_path = tmp_path / "swarm.db"
    with start_http_server(db_path) as server:
        async with http_mcp_session(server.mcp_url) as session:
            project = await call(session, "create_project", goal="sum", constraints="")
            project_id = project["id"]
            first = await call(
                session,
                "artifact_put",
                project_id=project_id,
                name="one.txt",
                content_b64=b64_encode(b"aaaa"),
                agent_id="impl-1",
            )
            second = await call(
                session,
                "artifact_put",
                project_id=project_id,
                name="two.txt",
                content_b64=b64_encode(b"bbbb"),
                agent_id="impl-1",
            )
            assert first["project_bytes"] == 4
            assert second["project_bytes"] == 8
            assert second["max_project_bytes"] == MAX_PROJECT_BYTES
            assert second["project_bytes"] <= MAX_PROJECT_BYTES
    conn = sqlite3.connect(db_path)
    try:
        row = conn.execute(
            "SELECT artifact_bytes FROM projects WHERE id=?", (project_id,)
        ).fetchone()
    finally:
        conn.close()
    assert row is not None
    assert row[0] == 8


def test_ref_grammar(tmp_path: Path):
    asyncio.run(_refs(tmp_path))


async def _refs(tmp_path: Path) -> None:
    db_path = tmp_path / "swarm.db"
    valid = ("a", "a" + "b" * 63, "slice/main", "a.b_c-d", "release")
    invalid = ("", "A", "a" * 65, "a/../b", "a//b", "a/", "/a", "..", "release/")
    assert all(ref_is_valid(ref) for ref in valid)
    assert not any(ref_is_valid(ref) for ref in invalid)
    with start_http_server(db_path) as server:
        async with http_mcp_session(server.mcp_url) as session:
            project = await call(session, "create_project", goal="refs", constraints="")
            project_id = project["id"]
            await call(
                session,
                "register_donor",
                agent_id="impl-1",
                capabilities=["build"],
            )
            stored = await call(
                session,
                "artifact_put",
                project_id=project_id,
                name="a.txt",
                content_b64=b64_encode(b"v"),
                agent_id="impl-1",
            )
            for ref in valid:
                promoted = await call(
                    session,
                    "artifact_promote",
                    project_id=project_id,
                    ref=ref,
                    artifact_id=stored["id"],
                    agent_id="impl-1",
                )
                assert promoted["ref"] == ref
            for ref in invalid:
                rejected = await session.call_tool(
                    "artifact_promote",
                    {
                        "project_id": project_id,
                        "ref": ref,
                        "artifact_id": stored["id"],
                        "agent_id": "impl-1",
                    },
                )
                assert_code(rejected, REF_INVALID)
            names = await call(session, "artifact_refs", project_id=project_id)
            assert [row["name"] for row in names] == sorted(valid)


def test_promote_compare_and_swap(tmp_path: Path):
    asyncio.run(_cas(tmp_path))


async def _cas(tmp_path: Path) -> None:
    db_path = tmp_path / "swarm.db"
    with start_http_server(db_path) as server:
        async with http_mcp_session(server.mcp_url) as session:
            project = await call(session, "create_project", goal="cas", constraints="")
            other = await call(session, "create_project", goal="else", constraints="")
            project_id = project["id"]
            await call(session, "register_donor", agent_id="impl-1", capabilities=["build"])
            first = await call(
                session,
                "artifact_put",
                project_id=project_id,
                name="v1.txt",
                content_b64=b64_encode(b"one"),
                agent_id="impl-1",
            )
            second = await call(
                session,
                "artifact_put",
                project_id=project_id,
                name="v2.txt",
                content_b64=b64_encode(b"two"),
                agent_id="impl-1",
            )
            foreign = await call(
                session,
                "artifact_put",
                project_id=other["id"],
                name="nope.txt",
                content_b64=b64_encode(b"no"),
                agent_id="impl-1",
            )
            opened = await call(
                session,
                "artifact_promote",
                project_id=project_id,
                ref="slice/main",
                artifact_id=first["id"],
                agent_id="impl-1",
            )
            assert opened["previous_artifact_id"] is None
            blind = await session.call_tool(
                "artifact_promote",
                {
                    "project_id": project_id,
                    "ref": "slice/main",
                    "artifact_id": second["id"],
                    "agent_id": "impl-1",
                },
            )
            assert_code(blind, REF_CONFLICT)
            stale = await session.call_tool(
                "artifact_promote",
                {
                    "project_id": project_id,
                    "ref": "slice/main",
                    "artifact_id": second["id"],
                    "agent_id": "impl-1",
                    "expected_current_artifact_id": foreign["id"],
                },
            )
            assert_code(stale, REF_CONFLICT)
            missing = await session.call_tool(
                "artifact_promote",
                {
                    "project_id": project_id,
                    "ref": "slice/other",
                    "artifact_id": foreign["id"],
                    "agent_id": "impl-1",
                },
            )
            assert_code(missing, ARTIFACT_NOT_FOUND)
            swapped = await call(
                session,
                "artifact_promote",
                project_id=project_id,
                ref="slice/main",
                artifact_id=second["id"],
                agent_id="impl-1",
                expected_current_artifact_id=first["id"],
            )
            assert swapped["previous_artifact_id"] == first["id"]
            refs = await call(session, "artifact_refs", project_id=project_id)
            current = {row["name"]: row for row in refs}
            assert current["slice/main"]["artifact_id"] == second["id"]
            assert "slice/other" not in current


def test_release_ref_requires_tier2(tmp_path: Path):
    asyncio.run(_release(tmp_path))


async def _release(tmp_path: Path) -> None:
    db_path = tmp_path / "swarm.db"
    with start_http_server(db_path) as server:
        async with http_mcp_session(server.mcp_url) as session:
            project = await call(session, "create_project", goal="rel", constraints="")
            project_id = project["id"]
            await call(session, "register_donor", agent_id="impl-1", capabilities=["build"])
            stored = await call(
                session,
                "artifact_put",
                project_id=project_id,
                name="ship.txt",
                content_b64=b64_encode(b"ship"),
                agent_id="impl-1",
            )
            plain = await call(
                session,
                "artifact_promote",
                project_id=project_id,
                ref="release",
                artifact_id=stored["id"],
                agent_id="impl-1",
            )
            assert plain["ref"] == "release"
            denied = await session.call_tool(
                "artifact_promote",
                {
                    "project_id": project_id,
                    "ref": "release/v1",
                    "artifact_id": stored["id"],
                    "agent_id": "impl-1",
                },
            )
            assert_code(denied, TIER_INSUFFICIENT)
            from support import assert_steer_ok, steer_post

            promoted = assert_steer_ok(
                steer_post(
                    server.base_url,
                    "/steer/donor-tier",
                    {"agent_id": "impl-1", "tier": "tier2"},
                    server.token,
                )
            )
            assert promoted["tier"] == "tier2"
            assert promoted["weight"] == 4
            allowed = await call(
                session,
                "artifact_promote",
                project_id=project_id,
                ref="release/v1",
                artifact_id=stored["id"],
                agent_id="impl-1",
            )
            assert allowed["ref"] == "release/v1"


def test_diff_uses_difflib_and_rejects_binary(tmp_path: Path):
    asyncio.run(_diff(tmp_path))


async def _diff(tmp_path: Path) -> None:
    db_path = tmp_path / "swarm.db"
    left = "alpha\nline\n"
    right = "beta\nline\n"
    with start_http_server(db_path) as server:
        async with http_mcp_session(server.mcp_url) as session:
            project = await call(session, "create_project", goal="diff", constraints="")
            project_id = project["id"]

            async def put(name: str, payload: bytes) -> dict:
                return await call(
                    session,
                    "artifact_put",
                    project_id=project_id,
                    name=name,
                    content_b64=b64_encode(payload),
                    agent_id="impl-1",
                )

            left_row = await put("left.txt", left.encode())
            right_row = await put("right.txt", right.encode())
            nul = await put("nul.bin", b"a\x00b")
            bad = await put("bad.bin", b"\xff\xfe")
            diff = await call(
                session,
                "artifact_diff",
                project_id=project_id,
                left_id=left_row["id"],
                right_id=right_row["id"],
            )
            assert diff["binary"] is False
            assert diff["diff"] == text_diff("left.txt", left, "right.txt", right)
            for pair in ((left_row["id"], nul["id"]), (bad["id"], right_row["id"])):
                rejected = await session.call_tool(
                    "artifact_diff",
                    {"project_id": project_id, "left_id": pair[0], "right_id": pair[1]},
                )
                assert_code(rejected, ARTIFACT_BINARY)


def test_http_artifact_put_get_and_sha_mismatch(tmp_path: Path):
    asyncio.run(_http_blobs(tmp_path))


async def _http_blobs(tmp_path: Path) -> None:
    db_path = tmp_path / "swarm.db"
    payload = b"via-http"
    digest = hashlib.sha256(payload).hexdigest()
    with start_http_server(db_path) as server:
        mismatch = http_request(
            server.base_url,
            "PUT",
            f"/artifacts/{'0' * 64}",
            content=payload,
        )
        assert_http_code(mismatch, 400, ARTIFACT_SHA_MISMATCH)
        missing = http_request(server.base_url, "GET", f"/artifacts/{digest}")
        assert_http_code(missing, 404, ARTIFACT_NOT_FOUND)
        stored = http_request(
            server.base_url, "PUT", f"/artifacts/{digest}", content=payload
        )
        body = stored.json()
        assert stored.status_code == 200, stored.text[:400]
        assert body["ok"] is True
        assert body["sha256"] == digest
        assert body["deduped"] is False
        path = blob_path(db_path, digest)
        inode = path.stat().st_ino
        again = http_request(
            server.base_url, "PUT", f"/artifacts/{digest}", content=payload
        )
        assert again.json()["deduped"] is True
        assert path.stat().st_ino == inode
        assert path.stat().st_mode & 0o777 == BLOB_MODE
        fetched = http_request(server.base_url, "GET", f"/artifacts/{digest}")
        assert fetched.status_code == 200
        assert fetched.content == payload
        media = fetched.headers.get("content-type", "")
        assert media.startswith("application/octet-stream")
        async with http_mcp_session(server.mcp_url) as session:
            via_tool = await call(session, "artifact_get", sha256=digest)
            assert b64_decode(via_tool["content_b64"]) == payload


def test_blob_tables_reject_update_and_delete(tmp_path: Path):
    asyncio.run(_seed_blob_rows(tmp_path))
    conn = sqlite3.connect(tmp_path / "swarm.db")
    conn.isolation_level = None
    try:
        for table, column in (
            ("blobs", "size"),
            ("artifacts", "size"),
            ("ref_history", "actor"),
        ):
            update_name, delete_name = trigger_names(table)
            found = {
                row[0]
                for row in conn.execute(
                    "SELECT name FROM sqlite_master WHERE type='trigger' AND tbl_name=?",
                    (table,),
                )
            }
            assert update_name in found, found
            assert delete_name in found, found
            with pytest_raises(sqlite3.IntegrityError):
                conn.execute(f"UPDATE {table} SET {column}={column}")
            with pytest_raises(sqlite3.IntegrityError):
                conn.execute(f"DELETE FROM {table}")
    finally:
        conn.close()


def pytest_raises(exc):
    import pytest

    return pytest.raises(exc, match="immutable")


async def _seed_blob_rows(tmp_path: Path) -> None:
    db_path = tmp_path / "swarm.db"
    with start_http_server(db_path) as server:
        async with http_mcp_session(server.mcp_url) as session:
            project = await call(session, "create_project", goal="trig", constraints="")
            await call(session, "register_donor", agent_id="impl-1", capabilities=["build"])
            stored = await call(
                session,
                "artifact_put",
                project_id=project["id"],
                name="t.txt",
                content_b64=b64_encode(b"t"),
                agent_id="impl-1",
            )
            await call(
                session,
                "artifact_promote",
                project_id=project["id"],
                ref="slice/t",
                artifact_id=stored["id"],
                agent_id="impl-1",
            )
