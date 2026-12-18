"""Locate the S0 kernel without vendoring or copying it.

Expected repository layout (this slice stacks on the S0 branch)::

    s0/btse/       <- the S0 kernel, unchanged
    s1/btse_s1/    <- this package

If a sibling ``s0/`` exists it wins, so a checkout always tests against
the kernel beside it.  Otherwise ``btse`` must already be importable
(for example ``PYTHONPATH=../s0`` from ``s1/``); nothing is downloaded.
"""

import sys
from pathlib import Path

_SIBLING = Path(__file__).resolve().parents[2] / "s0"
if (_SIBLING / "btse" / "__init__.py").is_file():
    _path = str(_SIBLING)
    if _path not in sys.path:
        sys.path.insert(0, _path)

import btse  # noqa: E402,F401
from btse import Kernel, Principal, Refusal, RefusingEngine, task_identity  # noqa: E402,F401
from btse.contracts import (  # noqa: E402,F401
    MAX_REQUEST_BYTES,
    SCOPES,
    canonical_json,
    format_timestamp,
    parse_timestamp,
    validate_id,
    validate_request,
    validate_vantage,
)
