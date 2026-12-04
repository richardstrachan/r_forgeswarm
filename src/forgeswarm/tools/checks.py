"""Verification runner: scoped, allowlisted command execution.

This is deliberately NOT an arbitrary code executor — MCP clients already
have those. It runs a small allowlist of build/test/lint commands with a hard
timeout and records the evidence (exit code + output) on the task, so
reviewers judge real check results instead of an agent's claim that
"tests pass".

``FORGESWARM_CHECKS_MODE``:

- ``local`` (default): allowlisted commands and a scrubbed child environment.
  Frozen acceptance suites use this mode. It is not safe for untrusted
  callers. An allowlisted interpreter still runs as the hub OS user.
- ``sandboxed``: a strict executable allowlist, not a flag denylist.
  Only ``pytest``, ``ruff``, ``mypy``, ``flake8``, ``black``, ``python``,
  and ``python3`` may run (``CHECKS_ARG_FORBIDDEN`` for ``make``, ``node``,
  ``npm``, ``npx``, shells, and anything else). ``python`` / ``python3``
  may only run an existing script file whose realpath is inside
  ``FORGESWARM_CHECKS_ROOT`` (``python3 script.py [args...]``), or
  ``python3 -m pytest`` / ``python3 -m unittest``. Every other ``-m``
  module (``timeit``, ``http``, ``pdb``, ``code``, ``venv``, ...),
  ``-c``, stdin ``-``, ``--``, and any flag before the script or ``-m``
  is ``CHECKS_ARG_FORBIDDEN``. Arguments that contain a ``data:`` URI are
  ``CHECKS_ARG_FORBIDDEN``. Arguments that resolve outside the checks root
  or name a hub secret file are ``CHECKS_PATH_FORBIDDEN``, including
  absolute paths smuggled after ``=``, ``:``, ``,``, or ``;``. Pytest
  (``pytest`` and ``python -m pytest``) is pinned to the checks root:
  the hub forces ``--rootdir``, ``--confcutdir``, and ``-c`` to a config
  inside that root, and sets ``PYTEST_DISABLE_PLUGIN_AUTOLOAD=1``.
  User ``-o`` / ``--override-ini``, ``-p``, ``-c``, ``--rootdir``,
  ``--confcutdir``, and linter ``--config`` flags are rejected. This is
  still only a cwd and argument guardrail for a trusted workspace repo.
  It is not an OS or container sandbox. A script file inside the checks
  root still runs as the hub user and can read ``/proc/<ppid>/environ``
  or walk the filesystem. Do not point untrusted remote donors at
  ``sandboxed``.
- ``disabled``: the only mode safe for untrusted remote donors on a
  single-user hub host. Non-steward ``run_checks`` is rejected
  (``CHECKS_DISABLED``). A steward bearer may still record a check.
  ``submit_for_review`` stays available. ``approve`` and ``complete_task``
  still require a passing check.
"""

from __future__ import annotations

import asyncio
import os
import shlex
import shutil
import signal
import subprocess
import time
from pathlib import Path

from mcp.server.fastmcp import FastMCP

from ..limits import coded
from ..store import Store, StoreError

ALLOWED_COMMANDS = {
    "pytest", "python", "python3", "uv", "pip",
    "ruff", "mypy", "black", "flake8",
    "npm", "pnpm", "yarn", "npx", "node", "tsc", "eslint", "jest", "vitest",
    "go", "cargo", "make",
}

MAX_OUTPUT_CHARS = 20_000
MAX_TIMEOUT = 600


# The child must not inherit swarm secrets. Windows needs a few system
# variables or Python cannot start; they are not credentials.
_CHILD_ENV_KEYS = ("PATH", "HOME", "LANG", "LC_ALL", "TMPDIR")
_WINDOWS_ENV_KEYS = ("SYSTEMROOT", "WINDIR", "PATHEXT", "COMSPEC", "TEMP", "TMP")
_CHECKS_MODES = ("local", "sandboxed", "disabled")
# Named explicitly, and also covered by the FORGESWARM_* prefix strip.
_SECRET_ENV_KEYS = (
    "FORGESWARM_STEER_TOKEN",
    "FORGESWARM_STEER_TOKEN_FILE",
    "FORGESWARM_FEDERATION_KEY_FILE",
)
_SECRET_FILE_ENV = ("FORGESWARM_FEDERATION_KEY_FILE", "FORGESWARM_STEER_TOKEN_FILE")


class ChecksConfigError(Exception):
    """Startup failure. ``line`` is the first stderr line (a stable code)."""

    def __init__(self, line: str) -> None:
        self.line = line
        super().__init__(line)


def validate_checks_config() -> str:
    """Return the checks mode. Unknown values and a missing sandbox root fail closed."""
    mode = os.environ.get("FORGESWARM_CHECKS_MODE", "local")
    if mode not in _CHECKS_MODES:
        raise ChecksConfigError("CONFIG_INVALID")
    if mode == "sandboxed":
        root = os.environ.get("FORGESWARM_CHECKS_ROOT", "")
        if not root or not os.path.isdir(root):
            raise ChecksConfigError("CHECKS_ROOT_MISSING")
    return mode


def review_under_checks_mode() -> str:
    """How ``submit_for_review`` interacts with ``FORGESWARM_CHECKS_MODE``.

    Submission does not execute a command, so it stays allowed in every mode,
    including ``disabled``. ``disabled`` is the only mode safe for untrusted
    remote donors on a single-user hub host: it rejects their ``run_checks``
    while a steward bearer may still record one. ``sandboxed`` is only a cwd
    and argument guardrail for a trusted repo, not a container. ``approve``
    and ``complete_task`` still require a passing check. An invalid mode does
    not block submission — startup already refuses to boot — and this returns
    ``"invalid"`` so the call site can log the policy without raising.
    """
    try:
        return validate_checks_config()
    except ChecksConfigError:
        return "invalid"


def scrubbed_child_env() -> dict[str, str]:
    """Environment passed to verification commands.

    Allowlist first, then unconditionally drop every ``FORGESWARM_*`` variable
    so a future allowlist entry cannot leak the steer token or the federation key.
    """
    env = {key: os.environ[key] for key in _CHILD_ENV_KEYS if os.environ.get(key)}
    if os.name == "nt":
        for key in _WINDOWS_ENV_KEYS:
            if os.environ.get(key) and key not in env:
                env[key] = os.environ[key]
        if "TMPDIR" not in env:
            env["TMPDIR"] = env.get("TEMP") or env.get("TMP") or ""
            if not env["TMPDIR"]:
                env.pop("TMPDIR", None)
    for key in list(env):
        upper = key.upper()
        if upper.startswith("FORGESWARM_") or upper in _SECRET_ENV_KEYS:
            env.pop(key, None)
    return env


def _caller_is_steward() -> bool:
    from ..federation import principal_now

    return principal_now() == "@steward"


def _cwd_inside_root(root: str, cwd: str) -> bool:
    """True when ``realpath(cwd)`` is the checks root or a directory inside it.

    ``..`` and symlink escapes resolve outside the root and return False.
    The root directory itself is an allowed cwd.
    """
    real_root = os.path.realpath(root)
    real_cwd = os.path.realpath(cwd)
    try:
        common = os.path.commonpath([real_root, real_cwd])
    except ValueError:
        return False
    return os.path.normcase(common) == os.path.normcase(real_root)


def _secret_file_targets() -> list[str]:
    targets: list[str] = []
    for name in _SECRET_FILE_ENV:
        raw = os.environ.get(name)
        if not raw:
            continue
        targets.append(raw)
        try:
            targets.append(os.path.realpath(raw))
        except OSError:
            continue
    return targets


def _secret_needles(path: str) -> set[str]:
    """Spellings of a secret path an argument might use."""
    forms = {path, path.replace("\\", "/"), path.replace("/", "\\")}
    try:
        real = os.path.realpath(path)
    except OSError:
        real = ""
    if real:
        forms.update({real, real.replace("\\", "/"), real.replace("/", "\\")})
    needles = set()
    for form in forms:
        if not form:
            continue
        needles.add(form)
        if os.name == "nt":
            needles.add(os.path.normcase(form))
    return needles


def _unfold_argument(arg: str) -> str:
    """Collapse escaped backslashes from a quoted command string.

    ``repr`` of a Windows path doubles every backslash, so the argument text
    is ``C:\\\\keys\\\\file`` while the configured path is ``C:\\keys\\file``.
    """
    unfolded = arg
    while "\\\\" in unfolded:
        unfolded = unfolded.replace("\\\\", "\\")
    if os.name == "nt":
        return os.path.normcase(unfolded)
    return unfolded


# Sandboxed mode does not use the local allowlist. A flag denylist is bypassed
# by other allowlisted tools (``python -m timeit``, ``make --eval``, ``node
# --import data:``, ``npx --yes node -e``).
_SANDBOX_EXES = frozenset({
    "pytest", "ruff", "mypy", "flake8", "black", "python", "python3",
})
_SANDBOX_PY = frozenset({"python", "python3"})
_SANDBOX_PY_MODULES = frozenset({"pytest", "unittest"})
_SANDBOX_LINTERS = frozenset({"ruff", "mypy", "flake8", "black"})
_PYTEST_FORBIDDEN_LONG = frozenset({
    "--override-ini",
    "--config-file",
    "--rootdir",
    "--confcutdir",
    "--pyargs",
    "--import-mode",
    "--pythonwarnings",
})
_LINTER_FORBIDDEN_LONG = frozenset({
    "--plugins",
    "--config",
    "--config-file",
    "--settings",
    "--rcfile",
})
_PYTEST_CONFIG_FILES = ("pytest.ini", "pyproject.toml", "setup.cfg", "tox.ini")


def _contains_data_uri(argv: list[str]) -> bool:
    return any("data:" in arg.lower() for arg in argv)


def _inside_root(root: str, candidate: str) -> bool:
    return _cwd_inside_root(root, candidate)


def _looks_like_path(text: str) -> bool:
    if text in {".", ".."} or os.path.isabs(text):
        return True
    if "/" in text or "\\" in text:
        return True
    return ".." in Path(text).parts


def _points_outside(text: str, workdir: Path, root: str) -> bool:
    """True when ``text`` is a path that is not inside the checks root."""
    if not text or text.startswith("-"):
        return False
    candidate = text if os.path.isabs(text) else str(workdir / text)
    try:
        resolved = os.path.realpath(candidate)
    except OSError:
        return True
    exists = os.path.lexists(candidate) or os.path.exists(resolved)
    if not _looks_like_path(text) and not exists:
        return False
    return not _inside_root(root, resolved)


def _colon_belongs_to_drive(buf: list[str]) -> bool:
    """True when the next ``:`` is a Windows drive separator, not a delimiter."""
    raw = "".join(buf)
    if len(raw) == 1 and raw.isalpha():
        return True
    slashed = raw.replace("/", "\\")
    prefix = "\\\\?\\"
    return len(slashed) == len(prefix) + 1 and slashed.startswith(prefix) and slashed[-1].isalpha()


def _split_path_segments(text: str) -> list[str]:
    """Split on ``=``, ``:``, ``,``, and ``;`` without breaking drive letters."""
    unfolded = _unfold_argument(text)
    segments: list[str] = []
    buf: list[str] = []
    for char in unfolded:
        if char == ":" and _colon_belongs_to_drive(buf):
            buf.append(char)
            continue
        if char in "=,:;":
            segments.append("".join(buf))
            buf = []
            continue
        buf.append(char)
    segments.append("".join(buf))
    cleaned = []
    for segment in segments:
        piece = segment.strip().strip("\"'")
        if piece:
            cleaned.append(piece)
    return cleaned


def _is_rooted_path(text: str) -> bool:
    """Absolute, home, UNC, ``\\\\?\\``, or drive-relative (``C:foo`` / ``C:\\foo``)."""
    if text.startswith("~") or text.startswith("/") or text.startswith("\\"):
        return True
    if len(text) >= 2 and text[0].isalpha() and text[1] == ":":
        return True
    return os.path.isabs(text)


def _resolve_rooted(text: str) -> str:
    expanded = os.path.expanduser(text) if text.startswith("~") else text
    if os.name != "nt" and len(expanded) >= 2 and expanded[0].isalpha() and expanded[1] == ":":
        return expanded
    if not os.path.isabs(expanded):
        expanded = os.path.abspath(expanded)
    return os.path.realpath(expanded)


def _segment_outside(segment: str, workdir: Path, root: str) -> bool:
    if _is_rooted_path(segment):
        if os.name != "nt" and len(segment) >= 2 and segment[0].isalpha() and segment[1] == ":":
            return True
        try:
            resolved = _resolve_rooted(segment)
        except OSError:
            return True
        if _is_secret_path(resolved):
            return True
        return not _inside_root(root, resolved)
    if _points_outside(segment, workdir, root):
        return True
    candidate = segment if os.path.isabs(segment) else str(workdir / segment)
    try:
        resolved = os.path.realpath(candidate)
    except OSError:
        return False
    return _is_secret_path(resolved)


def _is_secret_path(resolved: str) -> bool:
    wanted = os.path.normcase(resolved)
    for item in _secret_file_targets():
        try:
            if os.path.normcase(os.path.realpath(item)) == wanted:
                return True
        except OSError:
            continue
    return False


def _arg_points_outside(arg: str, workdir: Path, root: str) -> bool:
    """True when any path piece of ``arg`` escapes the checks root or a secret file.

    Pieces are split on ``=``, ``:``, ``,``, and ``;``. A Windows drive letter
    (``C:`` or ``\\\\?\\C:``) stays attached to its path.
    """
    for segment in _split_path_segments(arg):
        if _segment_outside(segment, workdir, root):
            return True
    return False


def _script_inside(script: str, workdir: Path, root: str) -> bool:
    if not script or script == "-" or script == "--" or script.startswith("-"):
        return False
    candidate = script if os.path.isabs(script) else str(workdir / script)
    try:
        resolved = os.path.realpath(candidate)
    except OSError:
        return False
    return os.path.isfile(resolved) and _inside_root(root, resolved)


def _long_flag(arg: str) -> str:
    if not arg.startswith("--"):
        return ""
    return arg.split("=", 1)[0]


def _short_option_letters(arg: str) -> str:
    """Option letters in a short cluster. ``-o``, ``-p``, ``-c``, and ``-W`` consume the rest."""
    if not arg.startswith("-") or arg.startswith("--") or len(arg) < 2:
        return ""
    body = arg[1:].split("=", 1)[0]
    letters: list[str] = []
    for char in body:
        letters.append(char)
        if char in {"o", "p", "c", "W"}:
            break
    return "".join(letters)


def _is_pytest_invocation(exe: str, argv: list[str]) -> bool:
    if exe == "pytest":
        return True
    return exe in _SANDBOX_PY and len(argv) >= 3 and argv[1] == "-m" and argv[2] == "pytest"


def _warning_module_ref(spec: str) -> bool:
    """True when a ``-W`` filter names a category/module Python would import."""
    if not spec:
        return False
    parts = spec.split(":")
    if len(parts) >= 3 and "." in parts[2]:
        return True
    if len(parts) >= 4 and parts[3].strip():
        return True
    return "." in spec and ":" in spec


def _warning_spec(arg: str, following: str | None) -> str:
    if arg.startswith("--pythonwarnings"):
        if "=" in arg:
            return arg.split("=", 1)[1]
        return following or ""
    if arg.startswith("-W") and len(arg) > 2:
        value = arg[2:]
        return value[1:] if value.startswith("=") else value
    return following or ""


def _pytest_flag_forbidden(arg: str, following: str | None) -> bool:
    long = _long_flag(arg)
    if long in _PYTEST_FORBIDDEN_LONG - {"--pythonwarnings"}:
        return True
    if long == "--pythonwarnings":
        return _warning_module_ref(_warning_spec(arg, following))
    letters = _short_option_letters(arg)
    if "o" in letters or "p" in letters or "c" in letters:
        return True
    if "W" in letters:
        return _warning_module_ref(_warning_spec(arg, following))
    return False


def _linter_flag_forbidden(arg: str) -> bool:
    return _long_flag(arg) in _LINTER_FORBIDDEN_LONG


def _forbidden_tool_flag(exe: str, argv: list[str], args: list[str]) -> bool:
    pytest = _is_pytest_invocation(exe, argv)
    linter = exe in _SANDBOX_LINTERS
    if not pytest and not linter:
        return False
    for index, arg in enumerate(args):
        following = args[index + 1] if index + 1 < len(args) else None
        if pytest and _pytest_flag_forbidden(arg, following):
            return True
        if linter and _linter_flag_forbidden(arg):
            return True
    return False


def _file_has_pytest_config(path: str) -> bool:
    name = os.path.basename(path).lower()
    if name == "pytest.ini":
        return True
    try:
        text = Path(path).read_text(encoding="utf-8", errors="replace").lower()
    except OSError:
        return False
    if name == "pyproject.toml":
        return "[tool.pytest" in text
    if name in {"setup.cfg", "tox.ini"}:
        return "[pytest]" in text or "[tool:pytest]" in text
    return False


def _ensure_pytest_config(root: str) -> str:
    """A pytest config file inside ``root``. Parents above the jail are never used."""
    real_root = os.path.realpath(root)
    for name in _PYTEST_CONFIG_FILES:
        candidate = os.path.join(real_root, name)
        if os.path.isfile(candidate) and _inside_root(real_root, candidate) and _file_has_pytest_config(candidate):
            return candidate
    generated = os.path.join(real_root, ".forgeswarm-pytest.ini")
    if not os.path.isfile(generated):
        Path(generated).write_text("[pytest]\n", encoding="utf-8")
    return generated


def _pin_pytest_argv(argv: list[str], root: str) -> list[str]:
    real_root = os.path.realpath(root)
    config = _ensure_pytest_config(real_root)
    return [*argv, "--rootdir", real_root, "--confcutdir", real_root, "-c", config]


def _sandbox_violation(exe: str, argv: list[str], workdir: Path, root: str) -> str | None:
    """Return a rejection code, or None when the sandboxed command is allowed.

    ``local`` mode does not call this. Python may only be ``python script.py``
    with the script file inside the checks root, or ``python -m pytest`` /
    ``python -m unittest``.
    """
    if exe not in _SANDBOX_EXES:
        return "CHECKS_ARG_FORBIDDEN"
    if _contains_data_uri(argv):
        return "CHECKS_ARG_FORBIDDEN"
    if exe in _SANDBOX_PY:
        if len(argv) < 2 or argv[1] in {"-", "--"} or (argv[1].startswith("-") and argv[1] != "-m"):
            return "CHECKS_ARG_FORBIDDEN"
        if argv[1] == "-m":
            if len(argv) < 3 or argv[2] not in _SANDBOX_PY_MODULES:
                return "CHECKS_ARG_FORBIDDEN"
            rest = argv[3:]
        elif _points_outside(argv[1], workdir, root):
            return "CHECKS_PATH_FORBIDDEN"
        elif not _script_inside(argv[1], workdir, root):
            return "CHECKS_ARG_FORBIDDEN"
        else:
            rest = argv[2:]
    else:
        rest = argv[1:]
    if _forbidden_tool_flag(exe, argv, rest):
        return "CHECKS_ARG_FORBIDDEN"
    for arg in rest:
        if _arg_points_outside(arg, workdir, root):
            return "CHECKS_PATH_FORBIDDEN"
    return None


def _argv_points_at_secret(argv: list[str], workdir: Path) -> bool:
    """True when an argument names a configured hub secret file."""
    secrets = _secret_file_targets()
    if not secrets:
        return False
    needles: set[str] = set()
    real_secrets: set[str] = set()
    for item in secrets:
        needles.update(_secret_needles(item))
        try:
            real_secrets.add(os.path.normcase(os.path.realpath(item)))
        except OSError:
            continue
    for arg in argv:
        folded = _unfold_argument(arg)
        if any(needle and (needle in arg or needle in folded) for needle in needles):
            return True
        for text in (arg, folded):
            candidate = text if os.path.isabs(text) else str(workdir / text)
            try:
                resolved = os.path.normcase(os.path.realpath(candidate))
            except OSError:
                continue
            if resolved in real_secrets:
                return True
    return False


def _truncate(text: str) -> str:
    if len(text) <= MAX_OUTPUT_CHARS:
        return text
    return text[:MAX_OUTPUT_CHARS] + f"\n... [truncated, {len(text)} chars total]"


def _decode_output(value: str | bytes | None) -> str:
    if value is None:
        return ""
    if isinstance(value, bytes):
        return value.decode(errors="replace")
    return value


def _kill_process_tree(proc: subprocess.Popen) -> None:
    """Kill the child and grandchildren started in its session or job."""
    if os.name == "posix":
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
    else:
        subprocess.run(
            ["taskkill", "/F", "/T", "/PID", str(proc.pid)],
            capture_output=True,
            check=False,
        )
        try:
            proc.kill()
        except OSError:
            pass
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=5)


def _execute(
    argv: list[str],
    workdir: Path,
    timeout_seconds: int,
    extra_env: dict[str, str] | None = None,
) -> tuple[int, str, str, float]:
    """Run a verification command off the ASGI thread.

    On POSIX the child is a new session so a timeout can SIGKILL the whole
    group, including grandchildren. Windows uses a new process group and
    ``taskkill /T``.
    """
    start = time.monotonic()
    child_env = scrubbed_child_env()
    if extra_env:
        for key, value in extra_env.items():
            if not key.upper().startswith("FORGESWARM_"):
                child_env[key] = value
    popen_kwargs: dict = {
        "cwd": str(workdir),
        "stdout": subprocess.PIPE,
        "stderr": subprocess.PIPE,
        "shell": False,
        "env": child_env,
    }
    if os.name == "posix":
        popen_kwargs["start_new_session"] = True
    else:
        popen_kwargs["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP
    proc = subprocess.Popen(argv, **popen_kwargs)
    try:
        stdout_raw, stderr_raw = proc.communicate(timeout=timeout_seconds)
        exit_code = proc.returncode if proc.returncode is not None else -1
        stdout = _decode_output(stdout_raw)
        stderr = _decode_output(stderr_raw)
    except subprocess.TimeoutExpired as exc:
        _kill_process_tree(proc)
        exit_code = -1
        stdout = _decode_output(exc.stdout)
        stderr = f"Timed out after {timeout_seconds}s."
        if proc.stdout is not None:
            proc.stdout.close()
        if proc.stderr is not None:
            proc.stderr.close()
    duration = round(time.monotonic() - start, 2)
    return exit_code, stdout, stderr, duration


def register(mcp: FastMCP, store: Store) -> None:
    @mcp.tool()
    async def run_checks(
        task_id: int,
        command: str,
        cwd: str,
        timeout_seconds: int = 120,
        agent_id: str = "",
    ) -> dict:
        """Run an allowlisted verification command (tests/linters/builds) for a task.

        Allowed executables: pytest, python, uv, pip, ruff, mypy, black, flake8,
        npm, pnpm, yarn, npx, node, tsc, eslint, jest, vitest, go, cargo, make.
        The command runs without a shell (no pipes/redirects), with a hard
        timeout, and the result is recorded on the task as review evidence.
        Include the relevant output in your submit_for_review content.

        ``FORGESWARM_CHECKS_MODE`` is ``local`` (default), ``sandboxed``, or
        ``disabled``. ``disabled`` is the only mode safe for untrusted remote
        donors on a single-user hub host: non-steward callers get
        ``CHECKS_DISABLED``, and a steward bearer may still run checks.
        ``sandboxed`` allows only pytest, ruff, mypy, flake8, black, python,
        and python3. Python may run a script file inside
        ``FORGESWARM_CHECKS_ROOT`` or ``-m pytest`` / ``-m unittest`` only
        (``CHECKS_ARG_FORBIDDEN`` otherwise, including ``-c``, ``-m timeit``,
        ``make``, ``node``, ``npm``, and ``npx``). Pytest is pinned to the
        checks root (``--rootdir``, ``--confcutdir``, ``-c``, and
        ``PYTEST_DISABLE_PLUGIN_AUTOLOAD=1``). ``-o``, ``-p``, and linter
        ``--config`` flags are rejected. ``data:`` arguments are forbidden.
        Paths outside the checks root, including those smuggled after ``=``,
        are ``CHECKS_PATH_FORBIDDEN``.
        It is a cwd and argument guardrail for a trusted workspace, not an OS
        or container sandbox: a script file in the checks root still runs as
        the hub user. Every mode strips
        ``FORGESWARM_*`` from the child environment. ``submit_for_review``
        stays available when checks are disabled; approve still needs a
        passing check, which the steward can record.
        """
        try:
            mode = validate_checks_config()
        except ChecksConfigError as exc:
            raise StoreError(coded(exc.line, "run_checks configuration rejected")) from exc
        if mode == "disabled" and not _caller_is_steward():
            raise StoreError(coded(
                "CHECKS_DISABLED",
                "run_checks is disabled for non-steward callers."
                " submit_for_review is still accepted; approve and complete_task"
                " need a passing check recorded by a steward.",
            ))
        timeout_seconds = min(max(1, timeout_seconds), MAX_TIMEOUT)
        if "\x00" in command or "\n" in command or "\r" in command:
            raise StoreError("Command contains a forbidden control character.")
        if "://" in command.lower():
            raise StoreError(
                "run_checks does not fetch remote URLs. Pass a local verification command."
            )
        # POSIX-style splitting so quoted args work; put paths in `cwd`, not the command.
        argv = shlex.split(command, posix=True)
        if not argv:
            raise StoreError("Empty command.")
        exe = Path(argv[0]).name.lower().removesuffix(".exe")
        if mode == "sandboxed" and exe not in _SANDBOX_EXES:
            raise StoreError(coded(
                "CHECKS_ARG_FORBIDDEN",
                f"sandboxed run_checks only allows {sorted(_SANDBOX_EXES)}."
                " disabled is the only mode safe for untrusted remote donors.",
            ))
        if exe not in ALLOWED_COMMANDS:
            raise StoreError(
                f"'{exe}' is not in the allowlist {sorted(ALLOWED_COMMANDS)}."
                " run_checks is for verification commands only."
            )
        # Some images only ship python3. Keep the recorded command unchanged.
        resolved = shutil.which(argv[0])
        if resolved is None and exe == "python":
            resolved = shutil.which("python3")
        if resolved is None:
            raise StoreError(f"Executable '{argv[0]}' not found on this machine.")
        argv[0] = resolved
        store.assert_can_run_checks(task_id, agent_id)
        workdir = Path(cwd).resolve()
        if not workdir.is_dir():
            raise StoreError(f"cwd '{cwd}' is not a directory.")
        if mode == "sandboxed":
            root = os.environ.get("FORGESWARM_CHECKS_ROOT", "")
            if not _cwd_inside_root(root, cwd):
                raise StoreError(coded(
                    "CHECKS_CWD_FORBIDDEN",
                    "cwd is outside FORGESWARM_CHECKS_ROOT.",
                ))
            if _argv_points_at_secret(argv, workdir):
                raise StoreError(coded(
                    "CHECKS_PATH_FORBIDDEN",
                    "command arguments point at a hub secret file.",
                ))
            violation = _sandbox_violation(exe, argv, workdir, root)
            if violation == "CHECKS_PATH_FORBIDDEN":
                raise StoreError(coded(
                    "CHECKS_PATH_FORBIDDEN",
                    "command arguments point outside FORGESWARM_CHECKS_ROOT.",
                ))
            if violation == "CHECKS_ARG_FORBIDDEN":
                raise StoreError(coded(
                    "CHECKS_ARG_FORBIDDEN",
                    "sandboxed python may only run a script file inside"
                    " FORGESWARM_CHECKS_ROOT, or -m pytest / -m unittest."
                    " Pytest config, plugin, and override flags are rejected."
                    " disabled is the only mode safe for untrusted remote donors.",
                ))

        extra_env = None
        if mode == "sandboxed" and _is_pytest_invocation(exe, argv):
            argv = _pin_pytest_argv(argv, root)
            extra_env = {"PYTEST_DISABLE_PLUGIN_AUTOLOAD": "1"}

        started = time.monotonic()
        try:
            exit_code, stdout, stderr, duration = await asyncio.to_thread(
                _execute, argv, workdir, timeout_seconds, extra_env
            )
        except FileNotFoundError:
            raise StoreError(f"Executable '{argv[0]}' not found on this machine.")

        # Real elapsed milliseconds. 0 is stored as 0 so scoring omits it.
        # Values above the 120s baseline stay large so efficiency is penalized.
        latency_ms = int((time.monotonic() - started) * 1000)
        if latency_ms < 0:
            latency_ms = 0
        record = store.record_check(
            task_id, command=command, exit_code=exit_code,
            stdout=_truncate(stdout), stderr=_truncate(stderr), duration_seconds=duration,
            latency_ms=latency_ms,
        )
        return {
            "check_id": record.id,
            "exit_code": exit_code,
            "passed": exit_code == 0,
            "duration_seconds": duration,
            "stdout": record.stdout,
            "stderr": record.stderr,
        }
