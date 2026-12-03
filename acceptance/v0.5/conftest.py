"""Make the frozen v0.5 acceptance modules importable under pytest.

``acceptance/v0.5`` is not a Python package. Tests import ``contract``,
``support``, and ``fed_ref`` as plain modules.
"""

from __future__ import annotations

import sys
from pathlib import Path

_DIR = str(Path(__file__).resolve().parent)
if _DIR not in sys.path:
    sys.path.insert(0, _DIR)
