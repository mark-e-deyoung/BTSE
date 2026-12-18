"""Locate the S1 library without vendoring or copying it.

Expected repository layout (this slice stacks on the S1 branch)::

    s0/btse/             <- the S0 kernel, unchanged
    s1/btse_s1/          <- the S1 library, Stage A lock fix included
    s1access/btse_access/<- this package

If a sibling ``s1/`` exists it wins; otherwise ``btse_s1`` must already
be importable (for example ``PYTHONPATH=../s1``).  Nothing is downloaded.
"""

import sys
from pathlib import Path

_SIBLING = Path(__file__).resolve().parents[2] / "s1"
if (_SIBLING / "btse_s1" / "__init__.py").is_file():
    _path = str(_SIBLING)
    if _path not in sys.path:
        sys.path.insert(0, _path)

import btse_s1  # noqa: E402,F401
from btse_s1 import LocalService, Principal, Refusal  # noqa: E402,F401
from btse_s1 import builtin_descriptors, synthetic_vantage  # noqa: E402,F401
from btse_s1.json_input import MAX_INPUT_BYTES, parse_json_bytes  # noqa: E402,F401
