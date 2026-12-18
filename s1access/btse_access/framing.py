"""Length-prefixed framing for btse-access/v1.

One frame = a 4-byte unsigned big-endian length N, then N bytes of
UTF-8 JSON.  Requests are bounded at the S1 input bound (16,384 bytes,
checked from the header *before* the payload is read, so an oversize
declaration is refused without buffering it).  Responses are bounded
at 262,144 bytes; the operations behind them are paged, so a
well-formed response never approaches it.
"""

from __future__ import annotations

import struct

from ._s1 import MAX_INPUT_BYTES
from .errors import AccessRefusal

MAX_FRAME_BYTES = MAX_INPUT_BYTES  # 16,384, same bound as S1 input
MAX_RESPONSE_BYTES = 262_144
_HEADER = struct.Struct(">I")


def write_frame(sock, payload: bytes) -> None:
    if len(payload) > MAX_RESPONSE_BYTES:
        raise AccessRefusal("REQUEST_TOO_LARGE", "response_too_large",
                            "The response exceeds the wire bound.")
    sock.sendall(_HEADER.pack(len(payload)) + payload)


def _read_exactly(sock, n: int) -> bytes | None:
    chunks = []
    remaining = n
    while remaining:
        chunk = sock.recv(remaining)
        if not chunk:
            return None  # clean EOF or a truncated frame; caller decides
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def read_frame(sock, limit: int = MAX_FRAME_BYTES) -> bytes | None:
    """Read one frame.  None means the peer closed with nothing pending.

    A truncated frame also yields None (nothing trustworthy to answer);
    an oversize declaration refuses before any payload is read.
    """
    header = _read_exactly(sock, _HEADER.size)
    if header is None:
        return None
    (length,) = _HEADER.unpack(header)
    if length == 0:
        raise AccessRefusal("BAD_FRAME", "empty_frame",
                            "A frame must carry one JSON object.")
    if length > limit:
        raise AccessRefusal(
            "REQUEST_TOO_LARGE", "frame_too_large",
            f"The frame declares {length} bytes; the bound is {limit}.")
    return _read_exactly(sock, length)
