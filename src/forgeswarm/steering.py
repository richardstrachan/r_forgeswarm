"""Token-gated human steering API and the barebones HTML console.

Served on the same host and port as the streamable HTTP MCP endpoint.
``FORGESWARM_STEER_TOKEN`` is compared exactly as a Bearer token, before the
body is validated. ``GET /`` is public.
"""

from __future__ import annotations

import hmac
import html
import os
from pathlib import Path
from typing import Any, Callable

from mcp.server.fastmcp import FastMCP
from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse

from .limits import HIGH_SIGNAL_TAG, NOISE_TAG
from .store import Store, StoreError

_SIGNAL_TAGS = (NOISE_TAG, HIGH_SIGNAL_TAG)
_configured_token: str | None = None
_token_configured = False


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
    if not expected or not header:
        return False
    prefix = "Bearer "
    if not header.startswith(prefix):
        return False
    provided = header[len(prefix):]
    return hmac.compare_digest(provided, expected)


def _authorized(request: Request) -> bool:
    return bearer_matches(request.headers.get("authorization"), expected_token())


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


def _render_dashboard(store: Store) -> str:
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
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>ForgeSwarm</title>
  <style>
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
  <form id="steer-console">
    <label>Token <input id="steer-token" type="password" autocomplete="off"></label>
    <label>Project <input id="steer-project" type="number" min="1" value="1"></label>
    <label>Entry <input id="steer-entry" type="number" min="1"></label>
    <label>Task <input id="steer-task" type="number" min="1"></label>
    <label>Decision <input id="steer-decision-id" type="number" min="1"></label>
    <label>Instruction <input id="steer-instruction" type="text"></label>
    <label>Decision text <input id="steer-decision" type="text"></label>
    <label>Rationale <input id="steer-rationale" type="text"></label>
    <p>
      <button type="button" data-testid="steer-tag-noise" data-steer="tag" data-tag="noise">Tag noise</button>
      <button type="button" data-testid="steer-tag-high-signal" data-steer="tag" data-tag="high-signal">Tag high-signal</button>
      <button type="button" data-testid="steer-pause" data-steer="pause">Pause</button>
      <button type="button" data-testid="steer-resume" data-steer="resume">Resume</button>
      <button type="button" data-testid="steer-redirect" data-steer="redirect">Redirect</button>
      <button type="button" data-testid="steer-override-decision" data-steer="override">Override decision</button>
      <button type="button" data-testid="steer-reopen-slice" data-steer="reopen">Reopen slice</button>
    </p>
  </form>
  <script>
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
      }}
    }});
  </script>
</body>
</html>
"""


def register(mcp: FastMCP, store: Store) -> None:
    """Attach the console and the six steering writes to the HTTP app."""

    @mcp.custom_route("/", methods=["GET"], name="dashboard")
    async def dashboard(_request: Request) -> HTMLResponse:
        return HTMLResponse(_render_dashboard(store))

    def route(path: str, name: str, handler: Callable[[dict[str, Any]], None]) -> None:
        async def endpoint(request: Request) -> JSONResponse:
            if not _authorized(request):
                return JSONResponse({"ok": False, "error": "unauthorized"}, status_code=401)
            try:
                body = await request.json()
            except Exception:
                return JSONResponse({"ok": False, "error": "invalid json"}, status_code=400)
            if not isinstance(body, dict):
                return JSONResponse({"ok": False, "error": "body must be an object"}, status_code=400)
            try:
                handler(body)
            except StoreError as exc:
                return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)
            except (TypeError, ValueError) as exc:
                return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)
            return JSONResponse({"ok": True})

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

    route("/steer/tag", "steer-tag", tag)
    route("/steer/pause", "steer-pause", pause)
    route("/steer/resume", "steer-resume", resume)
    route("/steer/redirect", "steer-redirect", redirect)
    route("/steer/override-decision", "steer-override-decision", override)
    route("/steer/reopen-slice", "steer-reopen-slice", reopen)
