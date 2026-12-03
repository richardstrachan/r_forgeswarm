"""HTTP hardening and federation routes for ForgeSwarm v0.5."""

from __future__ import annotations

import json
from typing import Any, Optional
from urllib.parse import urlsplit

from starlette.requests import Request
from starlette.responses import JSONResponse

from .clock import test_mode_enabled
from .federation import BODY_CAP, FedError, Federation, current, host_allowed, peer_trusted
from .steering import _authorized, _origin_allowed


def error_response(exc: FedError) -> JSONResponse:
    body: dict[str, Any] = {"ok": False, "code": exc.code}
    headers: dict[str, str] = {}
    if exc.retry_after is not None:
        body["retry_after"] = exc.retry_after
        headers["Retry-After"] = str(exc.retry_after)
    return JSONResponse(body, status_code=exc.status, headers=headers)


class FederationMiddleware:
    def __init__(self, app: Any, runtime: Federation) -> None:
        self.app = app
        self.runtime = runtime

    async def __call__(self, scope: dict, receive: Any, send: Any) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return
        await self._handle(scope, receive, send)

    async def _handle(self, scope: dict, receive: Any, send: Any) -> None:
        config = self.runtime.config
        headers = _headers(scope)
        path = scope.get("path") or "/"
        method = scope.get("method") or "GET"
        host = headers.get("host", "")
        # The acceptance harness syncs the frozen clock with a loopback Host on
        # plain HTTP. That test-only route stays reachable; every other path
        # still obeys the allowlist and HTTPS rule.
        harness = test_mode_enabled() and path == "/steer/_test/advance"
        if not harness and not host_allowed(host, config.allowed_hosts):
            await _send_error(send, FedError("HOST_NOT_ALLOWED"), self.runtime)
            return
        scheme = _effective_scheme(scope, headers, config)
        if config.require_https and scheme != "https" and path != "/healthz" and not harness:
            await _send_error(send, FedError("HTTPS_REQUIRED"), self.runtime)
            return
        origin = headers.get("origin")
        if origin:
            allowed = _origin_ok(origin, host, config.allowed_origins)
            if not allowed:
                await _send_error(send, FedError("CSRF_ORIGIN"), self.runtime)
                return
        if method == "OPTIONS":
            if origin and _origin_ok(origin, host, config.allowed_origins):
                await _send_preflight(send, origin, scheme == "https")
                return
            await _send_error(send, FedError("CSRF_ORIGIN"), self.runtime)
            return
        principal = None
        replay = receive
        if config.mode != "off" and _signed_scope(path, method):
            declared = headers.get("content-length")
            if declared and declared.isdigit() and int(declared) > BODY_CAP:
                await _send_error(send, FedError("BODY_TOO_LARGE"), self.runtime)
                return
            body, replay, too_big = await _read_body(receive)
            if too_big:
                await _send_error(send, FedError("BODY_TOO_LARGE"), self.runtime)
                return
            target = _target(scope)
            result = self.runtime.authenticate(method, target, headers, body)
            if isinstance(result, FedError):
                await _send_error(send, result, self.runtime)
                return
            principal = result
        if principal is not None:
            scope.setdefault("state", {})["fs_principal"] = principal

        async def send_wrapped(message: dict) -> None:
            if message.get("type") == "http.response.start":
                extra = _response_headers(scheme, origin, config.allowed_origins)
                merged = list(message.get("headers") or [])
                merged.extend(extra)
                message = {**message, "headers": merged}
            await send(message)

        await self.app(scope, replay, send_wrapped)


def serve_http(mcp: Any) -> None:
    import anyio
    import uvicorn

    app = mcp.streamable_http_app()
    runtime = current()
    if runtime.config.hardening:
        app = FederationMiddleware(app, runtime)
    config = uvicorn.Config(
        app,
        host=mcp.settings.host,
        port=mcp.settings.port,
        log_level=mcp.settings.log_level.lower(),
        proxy_headers=False,
    )
    anyio.run(_FlushingServer(config, runtime).serve)


class _FlushingServer:
    """Checkpoint WAL on SIGTERM so a copied database file contains the rows."""

    def __init__(self, config: Any, runtime: Federation) -> None:
        import uvicorn

        self._server = uvicorn.Server(config)
        self._runtime = runtime
        self._server.install_signal_handlers = self._install  # type: ignore[method-assign]

    def _install(self) -> None:
        import signal

        signal.signal(signal.SIGTERM, self._stop)
        signal.signal(signal.SIGINT, self._stop)

    def _stop(self, _signum: int, _frame: Any) -> None:
        self._runtime.checkpoint()
        self._server.should_exit = True

    async def serve(self) -> None:
        await self._server.serve()


def register_routes(mcp: Any) -> None:
    runtime = current()

    def steward(handler: Any, *, changing: bool = True):
        async def endpoint(request: Request) -> JSONResponse:
            if not _authorized(request):
                return error_response(FedError("UNAUTHORIZED"))
            if changing and not _origin_allowed(request):
                return error_response(FedError("CSRF_ORIGIN"))
            if runtime.config.mode == "off":
                return error_response(FedError("FEDERATION_DISABLED"))
            try:
                result = await handler(request)
            except FedError as exc:
                return error_response(exc)
            if isinstance(result, JSONResponse):
                return result
            return JSONResponse(result)

        return endpoint

    async def create_invite(request: Request) -> dict:
        return runtime.create_invite(await _json_object(request))

    async def list_invites(request: Request) -> dict:
        raw = request.query_params.get("include_inactive", "0")
        if raw not in ("0", "1"):
            raise FedError("FED_PARAM_INVALID")
        return runtime.list_invites(raw == "1")

    async def revoke_invite(request: Request) -> dict:
        body = await _json_object(request)
        reason = body.get("reason", "")
        if not isinstance(reason, str):
            raise FedError("FED_PARAM_INVALID")
        return runtime.revoke_invite(int(request.path_params["invite_id"]), reason)

    async def donor_revoke(request: Request) -> dict:
        body = await _json_object(request)
        return await runtime.revoke_donor(
            body.get("agent_id", ""),
            body.get("mode", "revoke"),
            body.get("reason", ""),
        )

    async def donor_restore(request: Request) -> dict:
        body = await _json_object(request)
        return await runtime.restore_donor(body.get("agent_id", ""), body.get("reason", ""))

    async def donor_rate(request: Request) -> dict:
        body = await _json_object(request)
        burst = body.get("rate_burst") if "rate_burst" in body else None
        interval = body.get("rate_interval_s") if "rate_interval_s" in body else None
        return runtime.set_donor_rate(body.get("agent_id", ""), burst, interval)

    async def project_flag(request: Request) -> dict:
        body = await _json_object(request)
        if "project_id" not in body or "federation_required" not in body:
            raise FedError("FED_PARAM_INVALID")
        return runtime.set_project_federation(body["project_id"], body["federation_required"])

    async def events(request: Request) -> dict:
        after, limit = _page(request)
        return runtime.list_events(after, limit)

    async def verify(request: Request) -> dict:
        return runtime.verify_log()

    mcp.custom_route("/steer/invites", methods=["POST"], name="steer-invites-create")(
        steward(create_invite)
    )
    mcp.custom_route("/steer/invites", methods=["GET"], name="steer-invites-list")(
        steward(list_invites, changing=False)
    )
    mcp.custom_route(
        "/steer/invites/{invite_id:int}/revoke",
        methods=["POST"],
        name="steer-invites-revoke",
    )(steward(revoke_invite))
    mcp.custom_route("/steer/donor-revoke", methods=["POST"], name="steer-donor-revoke")(
        steward(donor_revoke)
    )
    mcp.custom_route("/steer/donor-restore", methods=["POST"], name="steer-donor-restore")(
        steward(donor_restore)
    )
    mcp.custom_route("/steer/donor-rate", methods=["POST"], name="steer-donor-rate")(
        steward(donor_rate)
    )
    mcp.custom_route("/steer/federation", methods=["POST"], name="steer-federation")(
        steward(project_flag)
    )
    mcp.custom_route("/steer/federation/events", methods=["GET"], name="steer-federation-events")(
        steward(events, changing=False)
    )
    mcp.custom_route("/steer/federation/verify", methods=["GET"], name="steer-federation-verify")(
        steward(verify, changing=False)
    )

    @mcp.custom_route("/api/enroll", methods=["POST"], name="api-enroll")
    async def api_enroll(request: Request) -> JSONResponse:
        if not _origin_allowed(request):
            return error_response(FedError("CSRF_ORIGIN"))
        try:
            result = runtime.enroll(await _json_object(request))
        except FedError as exc:
            return error_response(exc)
        return JSONResponse(result)

    @mcp.custom_route("/api/federation", methods=["GET"], name="api-federation")
    async def api_federation(request: Request) -> JSONResponse:
        if not _origin_allowed(request):
            return error_response(FedError("CSRF_ORIGIN"))
        return JSONResponse(runtime.public_state())

    @mcp.custom_route("/healthz", methods=["GET"], name="healthz")
    async def healthz(request: Request) -> JSONResponse:
        return JSONResponse({"ok": True})

    @mcp.custom_route("/readyz", methods=["GET"], name="readyz")
    async def readyz(request: Request) -> JSONResponse:
        try:
            return JSONResponse(runtime.readiness())
        except FedError as exc:
            return error_response(exc)

    if test_mode_enabled():

        async def fail_ready(request: Request) -> dict:
            body = await _json_object(request)
            if "fail" not in body:
                raise FedError("FED_PARAM_INVALID")
            return runtime.set_fail_ready(body["fail"])

        mcp.custom_route("/steer/_test/fail-ready", methods=["POST"], name="steer-fail-ready")(
            steward(fail_ready)
        )


def _headers(scope: dict) -> dict[str, str]:
    found: dict[str, str] = {}
    for key, value in scope.get("headers") or []:
        found[key.decode("latin1").lower()] = value.decode("latin1")
    return found


def _target(scope: dict) -> str:
    raw = scope.get("raw_path") or scope.get("path", "/").encode("ascii")
    if isinstance(raw, str):
        path = raw
    else:
        path = raw.decode("ascii")
    query = scope.get("query_string") or b""
    if query:
        path = path + "?" + query.decode("ascii")
    return path


def _signed_scope(path: str, method: str) -> bool:
    if path == "/mcp" or path.startswith("/mcp/"):
        return True
    return method in ("GET", "PUT") and path.startswith("/artifacts/")


def _effective_scheme(scope: dict, headers: dict[str, str], config: Any) -> str:
    scheme = scope.get("scheme") or "http"
    client = scope.get("client")
    peer = client[0] if client else None
    if peer_trusted(peer, config.trust_networks):
        forwarded = headers.get("x-forwarded-proto", "")
        if forwarded:
            scheme = forwarded.split(",")[0].strip().lower()
    return scheme.lower()


def _origin_ok(origin: str, host: str, allowlist: tuple[str, ...]) -> bool:
    if urlsplit(origin).netloc == host:
        return True
    return origin in allowlist


async def _read_body(receive: Any) -> tuple[bytes, Any, bool]:
    payload = bytearray()
    buffered: list[dict] = []
    while True:
        message = await receive()
        if message["type"] != "http.request":
            buffered.append(message)
            break
        chunk = message.get("body", b"") or b""
        if len(payload) + len(chunk) > BODY_CAP:
            return b"", receive, True
        payload.extend(chunk)
        if not message.get("more_body", False):
            break
    sent = False

    async def replay() -> dict:
        nonlocal sent
        if not sent:
            sent = True
            return {"type": "http.request", "body": bytes(payload), "more_body": False}
        if buffered:
            return buffered.pop(0)
        return await receive()

    return bytes(payload), replay, False


def _response_headers(scheme: str, origin: Optional[str], allowlist: tuple[str, ...]) -> list[tuple[bytes, bytes]]:
    headers: list[tuple[bytes, bytes]] = []
    if scheme == "https":
        headers.append((b"strict-transport-security", b"max-age=31536000"))
    if origin and origin in allowlist:
        headers.append((b"access-control-allow-origin", origin.encode("latin1")))
        headers.append((b"vary", b"Origin"))
    return headers


async def _send_error(send: Any, exc: FedError, runtime: Federation) -> None:
    runtime.note_rejection(exc.code)
    body = {"ok": False, "code": exc.code}
    raw_headers = [(b"content-type", b"application/json")]
    if exc.retry_after is not None:
        body["retry_after"] = exc.retry_after
        raw_headers.append((b"retry-after", str(exc.retry_after).encode("ascii")))
    payload = json.dumps(body).encode("utf-8")
    raw_headers.append((b"content-length", str(len(payload)).encode("ascii")))
    await send({"type": "http.response.start", "status": exc.status, "headers": raw_headers})
    await send({"type": "http.response.body", "body": payload})


async def _send_preflight(send: Any, origin: str, https: bool) -> None:
    headers = [
        (b"access-control-allow-origin", origin.encode("latin1")),
        (b"vary", b"Origin"),
        (b"access-control-allow-methods", b"GET, POST, PUT, DELETE, OPTIONS"),
        (
            b"access-control-allow-headers",
            b"Authorization, Content-Type, Mcp-Session-Id, MCP-Protocol-Version, "
            b"X-FS-Agent, X-FS-Timestamp, X-FS-Nonce, X-FS-Signature",
        ),
        (b"access-control-max-age", b"600"),
        (b"content-length", b"0"),
    ]
    if https:
        headers.append((b"strict-transport-security", b"max-age=31536000"))
    await send({"type": "http.response.start", "status": 204, "headers": headers})
    await send({"type": "http.response.body", "body": b""})


async def _json_object(request: Request) -> dict:
    raw = await request.body()
    if raw == b"":
        return {}
    try:
        body = json.loads(raw)
    except Exception as exc:
        raise FedError("FED_PARAM_INVALID") from exc
    if not isinstance(body, dict):
        raise FedError("FED_PARAM_INVALID")
    return body


def _page(request: Request) -> tuple[int, int]:
    after_raw = request.query_params.get("after_seq", "0")
    limit_raw = request.query_params.get("limit", "100")
    if not after_raw.isdigit() or not limit_raw.isdigit():
        raise FedError("FED_PARAM_INVALID")
    return int(after_raw), int(limit_raw)
