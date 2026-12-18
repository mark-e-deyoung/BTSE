"""BTSE Stage B: local access layer for automation and agents (L0).

A Unix-socket front over the S1 library -- same validation, same
refusal codes, same semantics -- with HLIB-shaped local token files
(a local contract mechanism, not HLIB integration), a truthful
capabilities response, and a machine-readable error table.  Fake or
refusing engine only; no TCP, no HTTP, no real engine, no traffic.
"""

from .client import AccessClient, AccessError
from .errors import AccessRefusal
from .server import AccessServer

__all__ = ["AccessClient", "AccessError", "AccessRefusal", "AccessServer"]
