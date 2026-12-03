"""Token-gated steering API and the HTML console.

Served on the same host and port as the streamable HTTP MCP endpoint.
``FORGESWARM_STEER_TOKEN`` is compared exactly as a Bearer token, before the
body is validated. Cookies are ignored. No ``Access-Control-*`` header is set.
``GET /`` is public and carries a per-request CSP nonce.
"""

from __future__ import annotations

import hmac
import html
import os
import secrets
from pathlib import Path
from typing import Any, Callable, Optional
from urllib.parse import urlsplit

from mcp.server.fastmcp import FastMCP
from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse, Response

from . import v3ops
from .clock import domain_clock, test_mode_enabled
from .federation import current as federation_runtime
from .limits import HIGH_SIGNAL_TAG, NOISE_TAG
from .store import Store, StoreError
from .v3 import (
    AGENT_UNKNOWN,
    ARTIFACT_NOT_FOUND,
    ARTIFACT_SHA_MISMATCH,
    CSRF_ORIGIN,
    ROLE_CONFUSION,
    UNAUTHORIZED,
)
from .v4 import PIN_NOT_FOUND, PIN_TTL_SECONDS_DEFAULT

_SIGNAL_TAGS = (NOISE_TAG, HIGH_SIGNAL_TAG)
_configured_token: str | None = None
_token_configured = False

_HTTP_CODES = {
    AGENT_UNKNOWN,
    "TIER_INSUFFICIENT",
    "CAPABILITY_MISSING",
    "QUOTA_EXCEEDED",
    "RATE_LIMITED",
    "ARTIFACT_TOO_LARGE",
    "ARTIFACT_NAME",
    "ARTIFACT_BINARY",
    ARTIFACT_NOT_FOUND,
    ARTIFACT_SHA_MISMATCH,
    "PROJECT_QUOTA",
    "REF_INVALID",
    "REF_CONFLICT",
    "NOT_ELIGIBLE",
    "ALREADY_VOTED",
    "PROPOSAL_CLOSED",
    "DUPLICATE",
    UNAUTHORIZED,
    ROLE_CONFUSION,
    CSRF_ORIGIN,
    "PAUSED",
    "BUDGET_EXCEEDED",
    "CHECK_REQUIRED",
    "EARLY_STOP",
    PIN_NOT_FOUND,
    "ROLE_INVALID",
    "PROBE_NOT_FOUND",
    "CALIBRATION_REQUIRED",
    "PROBATION_LIMIT",
    "NO_ELIGIBLE_TASK",
}


def configure_token(token: str | None) -> None:
    """Remember the steering token outside the process environment."""
    global _configured_token, _token_configured
    _configured_token = token or None
    _token_configured = True


def resolve_token(file_path: str | None = None) -> str | None:
    """Load the steering token from a file, else from the environment."""
    path = file_path or os.environ.get("FORGESWARM_STEER_TOKEN_FILE")
    if path:
        text = Path(path).read_text(encoding="utf-8").strip()
        return text or None
    env_token = os.environ.get("FORGESWARM_STEER_TOKEN")
    return env_token or None


def expected_token() -> str | None:
    if _token_configured:
        return _configured_token
    return resolve_token()


def bearer_matches(header: str | None, expected: str | None) -> bool:
    token = bearer_token(header)
    if not expected or token is None:
        return False
    return hmac.compare_digest(token, expected)


def bearer_token(header: str | None) -> str | None:
    """Return the token only for a case-sensitive ``Bearer `` prefix."""
    if not header:
        return None
    prefix = "Bearer "
    if not header.startswith(prefix):
        return None
    provided = header[len(prefix):]
    if provided == "":
        return None
    return provided


def _authorized(request: Request) -> bool:
    return bearer_matches(request.headers.get("authorization"), expected_token())


def _origin_allowed(request: Request) -> bool:
    origin = request.headers.get("origin")
    if origin is None or origin == "":
        return True
    host = request.headers.get("host") or ""
    if urlsplit(origin).netloc == host:
        return True
    try:
        return origin in federation_runtime().config.allowed_origins
    except Exception:
        return False


def _need_int(body: dict[str, Any], key: str) -> int:
    if key not in body:
        raise ValueError(f"missing {key}")
    value = body[key]
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{key} must be an int")
    return value


def _need_str(body: dict[str, Any], key: str) -> str:
    if key not in body or not isinstance(body[key], str):
        raise ValueError(f"{key} must be a string")
    return body[key]


def _error(status: int, code: str, detail: str | None = None) -> JSONResponse:
    body: dict[str, Any] = {"ok": False, "code": code}
    if detail:
        body["error"] = detail
    return JSONResponse(body, status_code=status)


def _from_store(exc: StoreError) -> JSONResponse:
    text = str(exc)
    code = text.split(":", 1)[0]
    if code in _HTTP_CODES:
        status = 404 if code in (ARTIFACT_NOT_FOUND, PIN_NOT_FOUND) else 400
        return JSONResponse(
            {"ok": False, "code": code, "error": text}, status_code=status
        )
    return JSONResponse({"ok": False, "error": text}, status_code=400)


def _ok(result: Any = None) -> JSONResponse:
    payload: dict[str, Any] = {"ok": True}
    if isinstance(result, dict):
        payload.update(result)
    return JSONResponse(payload)


def _csp(nonce: str) -> str:
    return (
        "default-src 'none'; "
        f"script-src 'nonce-{nonce}'; "
        f"style-src 'nonce-{nonce}'; "
        "connect-src 'self'; img-src 'self'; base-uri 'none'; form-action 'self'"
    )


def _render_dashboard(store: Store, nonce: str) -> str:
    board: list[str] = []
    briefs: list[str] = []
    try:
        projects = store.list_projects()
    except Exception:
        projects = []
    if not projects:
        board.append("<p>No missions yet.</p>")
        briefs.append("No project selected.")
    for project in projects:
        tasks = store.list_tasks(project.id)
        paused = "paused" if project.paused else project.status
        board.append(
            f"<h2>#{project.id} {html.escape(project.goal)} "
            f"<small>({html.escape(paused)})</small></h2>"
        )
        if not tasks:
            board.append("<p>No slices.</p>")
        else:
            board.append("<ul>")
            for task in tasks:
                holder = f" · {html.escape(task.claimed_by)}" if task.claimed_by else ""
                board.append(
                    f"<li>#{task.id} {html.escape(task.title)} — "
                    f"{html.escape(task.status)}{holder}</li>"
                )
            board.append("</ul>")
        try:
            briefs.append(store.frontier_brief(project.id))
        except StoreError as exc:
            briefs.append(str(exc))
    brief_text = "\n\n".join(briefs)
    try:
        state = v3ops.console_state(store)
    except Exception:
        state = {
            "donors": [],
            "proposals": [],
            "artifacts": [],
            "refs": [],
            "ledgers": [],
        }
    donors = "".join(
        f"<li>{html.escape(row['agent_id'])} · {html.escape(row['tier'])} "
        f"· weight {row['weight']}</li>"
        for row in state["donors"]
    ) or "<li>No donors.</li>"
    proposals = "".join(
        f"<li>#{row['id']} {html.escape(row['kind'])} · {html.escape(row['status'])} "
        f"yes {row['yes_weight']} / no {row['no_weight']}</li>"
        for row in state["proposals"]
    ) or "<li>No proposals.</li>"
    artifacts = "".join(
        f"<li>#{row['id']} {html.escape(row['name'])} · {html.escape(row['sha256'][:12])}</li>"
        for row in state["artifacts"]
    ) or "<li>No artifacts.</li>"
    heads = "".join(
        f"project {row['project_id']}: {html.escape(row['head'])} "
        f"({row['entries']} entries, {row['total_units']} units)\n"
        for row in state["ledgers"]
    ) or "No ledger entries."
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>ForgeSwarm</title>
  <style nonce="{nonce}">
    body {{ font: 15px/1.45 ui-sans-serif, system-ui, sans-serif; margin: 1.5rem; }}
    pre {{ white-space: pre-wrap; background: #f4f4f1; padding: 1rem; }}
    button {{ margin: 0.25rem 0.25rem 0.25rem 0; }}
    label {{ display: block; margin-top: 0.5rem; }}
  </style>
</head>
<body>
  <h1>ForgeSwarm</h1>
  <section data-testid="mission-board">
    {''.join(board)}
  </section>
  <pre data-testid="frontier-brief">{html.escape(brief_text)}</pre>
  <section data-testid="donor-list"><ul>{donors}</ul></section>
  <section data-testid="proposal-list"><ul>{proposals}</ul></section>
  <section data-testid="artifact-list"><ul>{artifacts}</ul></section>
  <pre data-testid="ledger-head">{html.escape(heads)}</pre>
  <section data-testid="federation-panel">
    <h2>Federation</h2>
    <pre data-testid="fed-mode"></pre>
    <pre data-testid="fed-donors-active"></pre>
    <pre data-testid="fed-donors-quarantined"></pre>
    <pre data-testid="fed-donors-revoked"></pre>
    <pre data-testid="fed-invites-active"></pre>
    <pre data-testid="fed-events-head"></pre>
  </section>
  <section data-testid="routing">
    <h2>Routing</h2>
    <pre data-testid="routing-donor"></pre>
    <pre data-testid="routing-scores"></pre>
    <pre data-testid="routing-calibration"></pre>
    <pre data-testid="routing-pin"></pre>
    <pre data-testid="routing-cooldown"></pre>
    <pre data-testid="routing-next"></pre>
  </section>
  <form id="steer-console">
    <label>Token <input id="steer-token" type="password" autocomplete="off"></label>
    <label>Project <input id="steer-project" type="number" min="1" value="1"></label>
    <label>Entry <input id="steer-entry" type="number" min="1"></label>
    <label>Task <input id="steer-task" type="number" min="1"></label>
    <label>Decision <input id="steer-decision-id" type="number" min="1"></label>
    <label>Instruction <input id="steer-instruction" type="text"></label>
    <label>Decision text <input id="steer-decision" type="text"></label>
    <label>Rationale <input id="steer-rationale" type="text"></label>
    <label>Proposal <input id="steer-proposal" type="number" min="1"></label>
    <label>Donor <input id="steer-donor" type="text"></label>
    <label>Tier <input id="steer-tier" type="text" value="tier1"></label>
    <p>
      <button type="button" data-testid="steer-tag-noise" data-steer="tag" data-tag="noise">Tag noise</button>
      <button type="button" data-testid="steer-tag-high-signal" data-steer="tag" data-tag="high-signal">Tag high-signal</button>
      <button type="button" data-testid="steer-pause" data-steer="pause">Pause</button>
      <button type="button" data-testid="steer-resume" data-steer="resume">Resume</button>
      <button type="button" data-testid="steer-redirect" data-steer="redirect">Redirect</button>
      <button type="button" data-testid="steer-override-decision" data-steer="override">Override decision</button>
      <button type="button" data-testid="steer-reopen-slice" data-steer="reopen">Reopen slice</button>
      <button type="button" data-testid="steer-veto" data-steer="veto">Veto proposal</button>
      <button type="button" data-testid="steer-donor-tier" data-steer="tier">Set donor tier</button>
      <button type="button" data-testid="steer-pin-release" data-steer="pin-release">Release pin</button>
    </p>
  </form>
  <script nonce="{nonce}">
    const token = () => document.getElementById("steer-token").value;
    const num = (id) => Number(document.getElementById(id).value);
    const text = (id) => document.getElementById(id).value;
    async function steer(path, body) {{
      const response = await fetch(path, {{
        method: "POST",
        headers: {{
          "Content-Type": "application/json",
          "Authorization": "Bearer " + token(),
        }},
        body: JSON.stringify(body),
      }});
      if (!response.ok) {{
        alert(await response.text());
        return;
      }}
      location.reload();
    }}
    async function loadState() {{
      const response = await fetch("/api/state");
      if (!response.ok) return;
      const state = await response.json();
      const proposals = document.querySelector("[data-testid='proposal-list']");
      const donors = document.querySelector("[data-testid='donor-list']");
      const artifacts = document.querySelector("[data-testid='artifact-list']");
      const ledger = document.querySelector("[data-testid='ledger-head']");
      if (proposals) {{
        proposals.textContent = (state.proposals || []).map((row) =>
          "#" + row.id + " " + row.kind + " " + row.status).join("\\n");
      }}
      if (donors) {{
        donors.textContent = (state.donors || []).map((row) =>
          row.agent_id + " " + row.tier).join("\\n");
      }}
      if (artifacts) {{
        artifacts.textContent = (state.artifacts || []).map((row) =>
          "#" + row.id + " " + row.name).join("\\n");
      }}
      if (ledger) {{
        ledger.textContent = (state.ledgers || []).map((row) =>
          "project " + row.project_id + ": " + row.head).join("\\n");
      }}
    }}
    document.getElementById("steer-console").addEventListener("click", (event) => {{
      const button = event.target.closest("button[data-steer]");
      if (!button) return;
      const project_id = num("steer-project");
      const action = button.dataset.steer;
      if (action === "tag") {{
        steer("/steer/tag", {{project_id, entry_id: num("steer-entry"), tag: button.dataset.tag}});
      }} else if (action === "pause") {{
        steer("/steer/pause", {{project_id}});
      }} else if (action === "resume") {{
        steer("/steer/resume", {{project_id}});
      }} else if (action === "redirect") {{
        steer("/steer/redirect", {{project_id, instruction: text("steer-instruction")}});
      }} else if (action === "override") {{
        steer("/steer/override-decision", {{
          project_id,
          decision_id: num("steer-decision-id"),
          decision: text("steer-decision"),
          rationale: text("steer-rationale"),
        }});
      }} else if (action === "reopen") {{
        steer("/steer/reopen-slice", {{project_id, task_id: num("steer-task")}});
      }} else if (action === "veto") {{
        steer("/steer/proposals/" + num("steer-proposal") + "/veto", {{}});
      }} else if (action === "tier") {{
        steer("/steer/donor-tier", {{agent_id: text("steer-donor"), tier: text("steer-tier")}});
      }} else if (action === "pin-release") {{
        steer("/steer/donor-pin-release", {{agent_id: text("steer-donor")}});
      }}
    }});
    async function loadRouting() {{
      const response = await fetch("/api/routing");
      if (!response.ok) return;
      const routing = await response.json();
      const donors = routing.donors || [];
      const donorNode = document.querySelector("[data-testid='routing-donor']");
      if (donorNode) {{
        donorNode.textContent = donors.map((row) => row.agent_id + " " + row.tier).join("\\n");
      }}
      const scores = document.querySelector("[data-testid='routing-scores']");
      if (scores) {{
        scores.textContent = donors.map((row) => row.agent_id + " " + row.tier_score).join("\\n");
      }}
      const calibration = document.querySelector("[data-testid='routing-calibration']");
      if (calibration) {{
        calibration.textContent = donors.map((row) => row.agent_id).join("\\n");
      }}
      const pin = document.querySelector("[data-testid='routing-pin']");
      if (pin) {{
        pin.textContent = donors.map((row) => row.pin ? row.agent_id : "").join("\\n");
      }}
      const cooldown = document.querySelector("[data-testid='routing-cooldown']");
      if (cooldown) {{
        cooldown.textContent = donors.map((row) => row.cooldown_until || "").join("\\n");
      }}
      const next = document.querySelector("[data-testid='routing-next']");
      if (next) {{
        next.textContent = donors.map((row) => String((row.next_dispatch || {{}}).task_id || "")).join("\\n");
      }}
    }}
    async function loadFederation() {{
      const response = await fetch("/api/federation");
      if (!response.ok) return;
      const fed = await response.json();
      const write = (id, value) => {{
        const node = document.querySelector("[data-testid='" + id + "']");
        if (node) node.textContent = value;
      }};
      const donors = fed.donors || {{}};
      const invites = fed.invites || {{}};
      const events = fed.events || {{}};
      write("fed-mode", String(fed.mode || ""));
      write("fed-donors-active", String(donors.active || 0));
      write("fed-donors-quarantined", String(donors.quarantined || 0));
      write("fed-donors-revoked", String(donors.revoked || 0));
      write("fed-invites-active", String(invites.active || 0));
      write("fed-events-head", String(events.head || ""));
    }}
    loadState();
    loadRouting();
    loadFederation();
  </script>
</body>
</html>
"""


def register(mcp: FastMCP, store: Store) -> None:
    """Attach the console, steering writes, artifacts, and the ledger."""

    def _foreign_origin(request: Request) -> Optional[JSONResponse]:
        """Block a cross-origin read that would commit proposal expiry."""
        if not _origin_allowed(request):
            return _error(403, CSRF_ORIGIN)
        return None

    @mcp.custom_route("/", methods=["GET"], name="dashboard")
    async def dashboard(request: Request) -> HTMLResponse | JSONResponse:
        denied = _foreign_origin(request)
        if denied is not None:
            return denied
        nonce = secrets.token_urlsafe(18)
        return HTMLResponse(
            _render_dashboard(store, nonce),
            headers={"Content-Security-Policy": _csp(nonce)},
        )

    @mcp.custom_route("/api/state", methods=["GET"], name="api-state")
    async def api_state(request: Request) -> JSONResponse:
        denied = _foreign_origin(request)
        if denied is not None:
            return denied
        try:
            state = v3ops.console_state(store)
        except StoreError as exc:
            return _from_store(exc)
        return _ok(state)

    @mcp.custom_route("/api/routing", methods=["GET"], name="api-routing")
    async def api_routing(request: Request) -> JSONResponse:
        denied = _foreign_origin(request)
        if denied is not None:
            return denied
        try:
            from . import v4ops

            body = v4ops.routing_view(store)
        except StoreError as exc:
            return _from_store(exc)
        return JSONResponse(body)

    def guard(request: Request, *, changing: bool) -> Optional[JSONResponse]:
        if not _authorized(request):
            return _error(401, UNAUTHORIZED)
        if changing and not _origin_allowed(request):
            return _error(403, CSRF_ORIGIN)
        return None

    def route(path: str, name: str, handler: Callable[[dict[str, Any]], Any]) -> None:
        async def endpoint(request: Request) -> JSONResponse:
            denied = guard(request, changing=True)
            if denied is not None:
                return denied
            try:
                body = await request.json()
            except Exception:
                return JSONResponse({"ok": False, "error": "invalid json"}, status_code=400)
            if not isinstance(body, dict):
                return JSONResponse(
                    {"ok": False, "error": "body must be an object"}, status_code=400
                )
            try:
                result = handler(body)
            except StoreError as exc:
                return _from_store(exc)
            except (TypeError, ValueError) as exc:
                return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)
            return _ok(result)

        mcp.custom_route(path, methods=["POST"], name=name)(endpoint)

    def tag(body: dict[str, Any]) -> None:
        chosen = _need_str(body, "tag")
        if chosen not in _SIGNAL_TAGS:
            raise ValueError("tag must be 'noise' or 'high-signal'")
        store.set_entry_tag(_need_int(body, "project_id"), _need_int(body, "entry_id"), chosen)

    def pause(body: dict[str, Any]) -> None:
        store.set_paused(_need_int(body, "project_id"), True)

    def resume(body: dict[str, Any]) -> None:
        store.set_paused(_need_int(body, "project_id"), False)

    def redirect(body: dict[str, Any]) -> None:
        store.set_steering(_need_int(body, "project_id"), _need_str(body, "instruction"))

    def override(body: dict[str, Any]) -> None:
        store.override_decision(
            _need_int(body, "project_id"),
            _need_int(body, "decision_id"),
            _need_str(body, "decision"),
            _need_str(body, "rationale"),
        )

    def reopen(body: dict[str, Any]) -> None:
        store.reopen_slice(_need_int(body, "project_id"), _need_int(body, "task_id"))

    def donor_tier(body: dict[str, Any]) -> dict:
        ttl = PIN_TTL_SECONDS_DEFAULT
        if "pin_ttl_seconds" in body:
            ttl = body["pin_ttl_seconds"]
            if isinstance(ttl, bool) or not isinstance(ttl, int):
                raise ValueError("pin_ttl_seconds must be an int")
            if ttl < 0:
                raise ValueError("pin_ttl_seconds must be >= 0")
        return v3ops.set_donor_tier(
            store, _need_str(body, "agent_id"), _need_str(body, "tier"), pin_ttl_seconds=ttl
        )

    def routing_flag(body: dict[str, Any]) -> dict:
        from . import v4ops

        enabled = body.get("enabled")
        if not isinstance(enabled, bool):
            raise ValueError("enabled must be a bool")
        return v4ops.set_routing(store, _need_int(body, "project_id"), enabled)

    def pin_release(body: dict[str, Any]) -> dict:
        from . import v4ops

        return v4ops.release_pin(store, _need_str(body, "agent_id"))

    def create_proposal(body: dict[str, Any]) -> dict:
        payload = body.get("payload")
        if not isinstance(payload, dict):
            raise ValueError("payload must be an object")
        return v3ops.create_proposal(
            store,
            _need_int(body, "project_id"),
            _need_str(body, "agent_id"),
            _need_str(body, "kind"),
            payload,
        )

    route("/steer/tag", "steer-tag", tag)
    route("/steer/pause", "steer-pause", pause)
    route("/steer/resume", "steer-resume", resume)
    route("/steer/redirect", "steer-redirect", redirect)
    route("/steer/override-decision", "steer-override-decision", override)
    route("/steer/reopen-slice", "steer-reopen-slice", reopen)
    route("/steer/donor-tier", "steer-donor-tier", donor_tier)
    route("/steer/routing", "steer-routing", routing_flag)
    route("/steer/donor-pin-release", "steer-donor-pin-release", pin_release)
    route("/steer/proposals", "steer-proposals-create", create_proposal)

    @mcp.custom_route("/steer/proposals", methods=["GET"], name="steer-proposals-list")
    async def list_proposals(request: Request) -> JSONResponse:
        foreign = _foreign_origin(request)
        if foreign is not None:
            return foreign
        denied = guard(request, changing=False)
        if denied is not None:
            return denied
        try:
            project_id = int(request.query_params["project_id"])
            proposals = v3ops.list_proposals(store, project_id)
        except (KeyError, TypeError, ValueError) as exc:
            return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)
        except StoreError as exc:
            return _from_store(exc)
        return _ok({"proposals": proposals})

    @mcp.custom_route("/steer/proposals/{proposal_id:int}", methods=["GET"], name="steer-proposal")
    async def one_proposal(request: Request) -> JSONResponse:
        foreign = _foreign_origin(request)
        if foreign is not None:
            return foreign
        denied = guard(request, changing=False)
        if denied is not None:
            return denied
        try:
            proposal = v3ops.get_proposal(store, int(request.path_params["proposal_id"]))
        except StoreError as exc:
            return _from_store(exc)
        return _ok(proposal)

    @mcp.custom_route(
        "/steer/proposals/{proposal_id:int}/veto",
        methods=["POST"],
        name="steer-proposal-veto",
    )
    async def veto(request: Request) -> JSONResponse:
        denied = guard(request, changing=True)
        if denied is not None:
            return denied
        if not _origin_allowed(request):
            return _error(403, CSRF_ORIGIN)
        try:
            result = v3ops.veto_proposal(store, int(request.path_params["proposal_id"]))
        except StoreError as exc:
            return _from_store(exc)
        return _ok(result)

    @mcp.custom_route("/steer/vote", methods=["POST"], name="steer-vote")
    async def vote(request: Request) -> JSONResponse:
        token = bearer_token(request.headers.get("authorization"))
        expected = expected_token()
        if token is not None and expected and hmac.compare_digest(token, expected):
            return _error(403, ROLE_CONFUSION)
        if token is None:
            return _error(401, UNAUTHORIZED)
        if not _origin_allowed(request):
            return _error(403, CSRF_ORIGIN)
        agent_id = v3ops.donor_id_for_secret(store, token)
        if agent_id is None:
            return _error(401, UNAUTHORIZED)
        try:
            body = await request.json()
        except Exception:
            return JSONResponse({"ok": False, "error": "invalid json"}, status_code=400)
        if not isinstance(body, dict):
            return JSONResponse({"ok": False, "error": "body must be an object"}, status_code=400)
        try:
            result = v3ops.cast_vote(
                store, _need_int(body, "proposal_id"), agent_id, _need_str(body, "choice")
            )
        except StoreError as exc:
            return _from_store(exc)
        except (TypeError, ValueError) as exc:
            return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)
        return _ok(result)

    @mcp.custom_route("/steer/tier-history", methods=["GET"], name="steer-tier-history")
    async def tier_history(request: Request) -> JSONResponse:
        denied = guard(request, changing=False)
        if denied is not None:
            return denied
        if not _origin_allowed(request):
            return _error(403, CSRF_ORIGIN)
        agent_id = request.query_params.get("agent_id", "")
        if not agent_id:
            return JSONResponse({"ok": False, "error": "missing agent_id"}, status_code=400)
        try:
            from . import v4ops

            return _ok({"entries": v4ops.tier_history(store, agent_id)})
        except StoreError as exc:
            return _from_store(exc)

    @mcp.custom_route("/steer/audit", methods=["GET"], name="steer-audit")
    async def audit(request: Request) -> JSONResponse:
        denied = guard(request, changing=False)
        if denied is not None:
            return denied
        try:
            return _ok(v3ops.get_audit(store))
        except StoreError as exc:
            return _from_store(exc)

    @mcp.custom_route("/steer/audit/verify", methods=["GET"], name="steer-audit-verify")
    async def audit_verify(request: Request) -> JSONResponse:
        denied = guard(request, changing=False)
        if denied is not None:
            return denied
        try:
            return _ok(v3ops.verify_audit(store))
        except StoreError as exc:
            return _from_store(exc)

    @mcp.custom_route("/ledger", methods=["GET"], name="ledger")
    async def ledger(request: Request) -> JSONResponse:
        denied = guard(request, changing=False)
        if denied is not None:
            return denied
        try:
            project_id = int(request.query_params["project_id"])
            return _ok(v3ops.get_ledger(store, project_id))
        except (KeyError, TypeError, ValueError) as exc:
            return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)
        except StoreError as exc:
            return _from_store(exc)

    @mcp.custom_route("/artifacts/{sha}", methods=["PUT"], name="artifact-put-http")
    async def put_blob(request: Request) -> Response:
        if not _origin_allowed(request):
            return _error(403, CSRF_ORIGIN)
        try:
            payload = await request.body()
            result = v3ops.store_blob(store, request.path_params["sha"], payload)
        except StoreError as exc:
            return _from_store(exc)
        return _ok(result)

    @mcp.custom_route("/artifacts/{sha}", methods=["GET"], name="artifact-get-http")
    async def get_blob(request: Request) -> Response:
        try:
            payload = v3ops.read_blob(store, request.path_params["sha"])
        except StoreError as exc:
            return _from_store(exc)
        return Response(content=payload, media_type="application/octet-stream")

    if test_mode_enabled():

        def advance(body: dict[str, Any]) -> dict:
            seconds = _need_int(body, "seconds")
            return {"now": domain_clock.advance(seconds)}

        route("/steer/_test/advance", "steer-test-advance", advance)

    from .fedhttp import register_routes

    register_routes(mcp)
