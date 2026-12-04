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
- ``sandboxed``: ``local``, plus a cwd jail under ``FORGESWARM_CHECKS_ROOT``,
  rejection of arguments that name the federation key or steer-token file,
  and rejection of inline code flags (``-c``, ``-e``, ``--eval``, ``-p``,
  and stdin ``-``) on ``python``, ``python3``, ``node``, and shells
  (``CHECKS_ARG_FORBIDDEN``). This is a cwd and argument guardrail for a
  trusted workspace repo. It is not an OS or container sandbox. A script
  file inside the checks root still runs as the hub user and can read
  ``/proc/<ppid>/environ`` or walk the filesystem. Do not point untrusted
  remote donors at ``sandboxed``.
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


# Inline code on these interpreters is not a check. Shells are listed so a
# future allowlist entry cannot smuggle ``sh -c``. They are not allowlisted today.
_INLINE_INTERPRETERS = frozenset({
    "python", "python3", "node",
    "bash", "sh", "dash", "zsh", "ksh", "ash", "busybox",
    "cmd", "powershell", "pwsh",
})
_INLINE_EXACT = frozenset({"-c", "-e", "--eval", "-p", "-"})
_INLINE_PREFIXES = ("--eval=", "-e=", "-c=", "-p=", "--print=", "--print")
_INLINE_CLUSTER_C = frozenset({
    "python", "python3", "bash", "sh", "dash", "zsh", "ksh", "ash", "busybox",
    "cmd", "powershell", "pwsh",
})


def _inline_code_forbidden(exe: str, argv: list[str]) -> bool:
    """True when sandboxed mode must refuse an inline code flag.

    ``python -c``, ``node -e`` / ``--eval`` / ``-p``, and stdin ``-`` run
    arbitrary code as the hub user. Clustered short options such as ``-Ic``
    count as ``-c``. ``pytest`` and ``python script.py`` do not.
    """
    name = exe.lower().removesuffix(".exe")
    if name not in _INLINE_INTERPRETERS and not name.startswith("python"):
        return False
    for arg in argv[1:]:
        if arg == "--":
            break
        if arg in _INLINE_EXACT or arg.startswith(_INLINE_PREFIXES):
            return True
        if not arg.startswith("-") or arg.startswith("--") or len(arg) <= 2:
            continue
        letters = arg[1:]
        if (name.startswith("python") or name in _INLINE_CLUSTER_C) and "c" in letters:
            return True
        if name == "node" and any(char in letters for char in "ep"):
            return True
    return False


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


def _execute(argv: list[str], workdir: Path, timeout_seconds: int) -> tuple[int, str, str, float]:
    """Run a verification command off the ASGI thread.

    On POSIX the child is a new session so a timeout can SIGKILL the whole
    group, including grandchildren. Windows uses a new process group and
    ``taskkill /T``.
    """
    start = time.monotonic()
    popen_kwargs: dict = {
        "cwd": str(workdir),
        "stdout": subprocess.PIPE,
        "stderr": subprocess.PIPE,
        "shell": False,
        "env": scrubbed_child_env(),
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
        ``sandboxed`` keeps cwd inside ``FORGESWARM_CHECKS_ROOT`` and rejects
        inline code flags on python, python3, node, and shells
        (``CHECKS_ARG_FORBIDDEN``). It is a cwd and argument guardrail for a
        trusted workspace, not an OS or container sandbox: a script file in
        the checks root still runs as the hub user. Every mode strips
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
            if _inline_code_forbidden(exe, argv):
                raise StoreError(coded(
                    "CHECKS_ARG_FORBIDDEN",
                    "sandboxed run_checks rejects inline code flags"
                    " (-c, -e, --eval, -p, and stdin -) on python, python3,"
                    " node, and shells. Run a script file inside"
                    " FORGESWARM_CHECKS_ROOT. disabled is the only mode safe"
                    " for untrusted remote donors.",
                ))

        started = time.monotonic()
        try:
            exit_code, stdout, stderr, duration = await asyncio.to_thread(
                _execute, argv, workdir, timeout_seconds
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
