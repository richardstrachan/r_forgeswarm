"""Verification runner: scoped, allowlisted command execution.

This is deliberately NOT an arbitrary code executor — MCP clients already
have those. It runs a small allowlist of build/test/lint commands with a hard
timeout and records the evidence (exit code + output) on the task, so
reviewers judge real check results instead of an agent's claim that
"tests pass".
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


def scrubbed_child_env() -> dict[str, str]:
    """Environment passed to verification commands."""
    env = {key: os.environ[key] for key in _CHILD_ENV_KEYS if os.environ.get(key)}
    if os.name == "nt":
        for key in _WINDOWS_ENV_KEYS:
            if os.environ.get(key) and key not in env:
                env[key] = os.environ[key]
        if "TMPDIR" not in env:
            env["TMPDIR"] = env.get("TEMP") or env.get("TMP") or ""
            if not env["TMPDIR"]:
                env.pop("TMPDIR", None)
    return env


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
        """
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
