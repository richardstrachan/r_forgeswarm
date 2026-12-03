"""Make the frozen acceptance modules importable under pytest.

`acceptance/v0.2` is not a Python package (the directory name is not an
identifier). Tests import `contract`, `support`, `token_budget`, and `harness`
as plain modules.
"""

from __future__ import annotations

import sys
from pathlib import Path

_DIR = str(Path(__file__).resolve().parent)
if _DIR not in sys.path:
    sys.path.insert(0, _DIR)
