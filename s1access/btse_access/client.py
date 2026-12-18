"""Reference client for btse-access/v1 (Python, standard library only).

An automation caller or a reasoning agent needs nothing else: point
it at the socket and a token file, and every operation mirrors the
in-process S1 library call of the same name.  Refusals raise
``AccessError`` carrying the server's code / reason / message /
unblock, so a caller can decide -- from the error table's semantics,
not from string matching -- whether to fix, wait, or stop.
"""

from __future__ import annotations

import json
import socket
from pathlib import Path

from .errors import AccessRefusal
from .framing import read_frame, write_frame
from .tokens import load_client_token


class AccessError(Exception):
    def __init__(self, error: dict) -> None:
        self.code = error.get("code", "INTERNAL")
        self.reason = error.get("reason", "")
        self.message = error.get("message", "")
        self.unblock = error.get("unblock", "")
        super().__init__(f"{self.code}: {self.reason}: {self.message}")

    def as_dict(self) -> dict:
        return {"code": self.code, "reason": self.reason,
                "message": self.message, "unblock": self.unblock}


class AccessClient:
    def __init__(self, socket_path, token_path=None):
        self._socket_path = str(socket_path)
        self._token = load_client_token(token_path) if token_path else None

    def call(self, op: str, params: dict | None = None,
             request_id: str | None = None, auth: bool = True):
        envelope: dict = {"op": op, "params": params or {}}
        if request_id is not None:
            envelope["request_id"] = request_id
        if auth and self._token is not None:
            envelope["auth"] = {"token_id": self._token["token_id"],
                                "secret": self._token["secret"]}
        payload = json.dumps(envelope).encode("utf-8")
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
            sock.connect(self._socket_path)
            write_frame(sock, payload)
            raw = read_frame(sock, limit=1 << 20)
        if raw is None:
            raise AccessError({"code": "INTERNAL",
                               "reason": "no_response",
                               "message": "The server closed without "
                                          "answering.",
                               "unblock": "Check the server is running "
                                          "on that socket."})
        body = json.loads(raw.decode("utf-8"))
        if not body.get("ok"):
            raise AccessError(body.get("error") or {})
        return body.get("result")

    # -- one method per operation, mirroring the library ------------------

    def health(self):
        return self.call("health", auth=False)

    def capabilities(self):
        return self.call("capabilities")

    def admit(self, request, descriptor=None, request_id=None):
        params = {"request": request}
        if descriptor is not None:
            params["descriptor"] = descriptor
        return self.call("admit", params, request_id=request_id)

    def read(self, task_id, request_id=None):
        return self.call("read", {"task_id": task_id},
                         request_id=request_id)

    def queue(self, limit=100, after=None, request_id=None):
        params = {"limit": limit}
        if after is not None:
            params["after"] = after
        return self.call("queue", params, request_id=request_id)

    def cancel(self, task_id, request_id=None):
        return self.call("cancel", {"task_id": task_id},
                         request_id=request_id)

    def audit(self, limit=100, after=None, request_id=None):
        params = {"limit": limit}
        if after is not None:
            params["after"] = after
        return self.call("audit", params, request_id=request_id)

    def run_next(self):
        return self.call("run_next")["task"]

    def retire(self, task_ids, consumer_acknowledged):
        return self.call("retire", {
            "task_ids": task_ids,
            "consumer_acknowledged": consumer_acknowledged})["retired"]

    def retention(self):
        return self.call("retention")


def token_auth(token_path) -> dict:
    """The auth block for hand-rolled callers building envelopes."""
    token = load_client_token(Path(token_path))
    return {"token_id": token["token_id"], "secret": token["secret"]}


__all__ = ["AccessClient", "AccessError", "AccessRefusal", "token_auth"]
