"""The machine-readable error table (errors.json) as a runtime lookup.

Every wire refusal carries the ``unblock`` text from this table, so an
automation caller or a reasoning agent can tell what would make the
call succeed -- or that nothing it can do will -- without reading code.
"""

from __future__ import annotations

import json
from pathlib import Path

_TABLE = json.loads((Path(__file__).with_name("errors.json"))
                    .read_text(encoding="utf-8"))
CODES: dict = _TABLE["codes"]


def entry(code: str) -> dict:
    found = CODES.get(code)
    if found is None:
        return {"meaning": "Unrecognised refusal code.",
                "unblock": "Treat as a permanent refusal for this request."}
    return found


def unblock_for(code: str) -> str:
    return entry(code)["unblock"]


class AccessRefusal(Exception):
    """A wire-level refusal in the same code/reason/message shape as S1."""

    def __init__(self, code: str, reason: str, message: str = "") -> None:
        self.code = code
        self.reason = reason
        self.message = message or entry(code)["meaning"]
        super().__init__(f"{code}: {reason}: {self.message}")

    def as_dict(self) -> dict:
        return {"code": self.code, "reason": self.reason,
                "message": self.message, "unblock": unblock_for(self.code)}
