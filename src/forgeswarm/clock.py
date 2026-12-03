"""Domain clock.

With ``FORGESWARM_TEST_MODE=1`` the clock is frozen at process import,
truncated to whole UTC seconds, and moves only when ``advance`` is called.
Otherwise it is wall time truncated to seconds.
"""

from __future__ import annotations

import os
import threading
from datetime import datetime, timedelta, timezone

_START = datetime.now(timezone.utc).replace(microsecond=0)


def test_mode_enabled() -> bool:
    return os.environ.get("FORGESWARM_TEST_MODE") == "1"


class DomainClock:
    def __init__(self) -> None:
        self._frozen = _START
        self._offset = 0
        self._lock = threading.Lock()

    def now(self) -> str:
        if not test_mode_enabled():
            return datetime.now(timezone.utc).isoformat(timespec="seconds")
        with self._lock:
            return (self._frozen + timedelta(seconds=self._offset)).isoformat(timespec="seconds")

    def advance(self, seconds: int) -> str:
        if not test_mode_enabled():
            raise RuntimeError("domain clock advance is only available in test mode")
        if isinstance(seconds, bool) or not isinstance(seconds, int):
            raise ValueError("seconds must be an int")
        with self._lock:
            self._offset += seconds
            current = self._frozen + timedelta(seconds=self._offset)
        return current.isoformat(timespec="seconds")


domain_clock = DomainClock()
