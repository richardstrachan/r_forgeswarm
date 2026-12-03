"""Make the frozen v0.4 acceptance modules importable under pytest.

``acceptance/v0.4`` is not a Python package. Tests import ``contract``,
``support``, and ``probe_ref`` as plain modules.
"""

from __future__ import annotations

import sys
from pathlib import Path

_DIR = str(Path(__file__).resolve().parent)
if _DIR not in sys.path:
    sys.path.insert(0, _DIR)
