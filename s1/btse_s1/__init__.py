"""BTSE S1: local-only synthetic input and queue (evidence tier L0)."""

from ._s0 import Principal, Refusal
from .fixtures import (FakeEngine, builtin_descriptors, descriptor_infohash,
                       synthetic_vantage, validate_descriptor)
from .json_input import MAX_INPUT_BYTES, parse_json_bytes
from .service import LocalService

__all__ = [
    "FakeEngine", "LocalService", "MAX_INPUT_BYTES", "Principal", "Refusal",
    "builtin_descriptors", "descriptor_infohash", "parse_json_bytes",
    "synthetic_vantage", "validate_descriptor",
]
