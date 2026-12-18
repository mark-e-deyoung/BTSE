"""Byte-bounded JSON input: the bound is checked before any parsing.

This replaces, for a local file/stdin surface, the safety the old bodyless
API got by impossibility (review F1).  Order matters and is tested: size,
then strict UTF-8, then a nesting-depth scan, then the JSON parser with
duplicate keys, non-finite constants, floats, and absurd integers refused.
Refusals use only the frozen S0 codes.
"""

from __future__ import annotations

import json

from ._s0 import MAX_REQUEST_BYTES, Refusal

MAX_INPUT_BYTES = MAX_REQUEST_BYTES  # 16,384: one request, never a stream
MAX_JSON_DEPTH = 32
_MAX_INT_DIGITS = 19  # 2**63-1 has 19 digits; contracts bound the values


def _invalid(reason: str, message: str = "") -> Refusal:
    return Refusal("INVALID_REQUEST", reason, message)


def _check_depth(text: str) -> None:
    depth = 0
    in_string = escaped = False
    for char in text:
        if in_string:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                in_string = False
            continue
        if char == '"':
            in_string = True
        elif char in "[{":
            depth += 1
            if depth > MAX_JSON_DEPTH:
                raise _invalid("json_too_deep",
                               f"JSON nesting exceeds {MAX_JSON_DEPTH}.")
        elif char in "]}":
            depth -= 1  # imbalance is the parser's error to report


def validate_json_tree(value) -> None:
    """Iterative depth + lone-surrogate check (no recursion to blow).

    JSON text can carry ``\\ud800`` escapes that decode to lone surrogates:
    valid ``json.loads`` output, but not encodable UTF-8, so they must be
    refused here rather than escaping later as a raw ``UnicodeEncodeError``
    (review S1-2).  The dict admission path uses the same walk, which also
    bounds its nesting (and cycles, which exceed the depth) before any
    recursive encoder sees it.
    """
    stack = [(value, 1)]
    while stack:
        item, depth = stack.pop()
        if isinstance(item, str):
            if any(0xD800 <= ord(char) <= 0xDFFF for char in item):
                raise _invalid("lone_surrogate",
                               "Lone surrogates are not valid UTF-8 text.")
        elif isinstance(item, dict):
            if depth > MAX_JSON_DEPTH:
                raise _invalid("json_too_deep",
                               f"JSON nesting exceeds {MAX_JSON_DEPTH}.")
            stack.extend((key, depth) for key in item)
            stack.extend((child, depth + 1) for child in item.values())
        elif isinstance(item, (list, tuple)):
            if depth > MAX_JSON_DEPTH:
                raise _invalid("json_too_deep",
                               f"JSON nesting exceeds {MAX_JSON_DEPTH}.")
            stack.extend((child, depth + 1) for child in item)


def _object(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise _invalid("duplicate_json_key",
                           "Duplicate object keys are refused, never merged.")
        obj[key] = value
    return obj


def _int(text: str) -> int:
    if len(text.lstrip("-")) > _MAX_INT_DIGITS:
        raise _invalid("json_integer_too_large")
    return int(text)


def _reject_number(_text: str):
    # No S1/S0 request field is a float, and NaN/Infinity are not JSON.
    raise _invalid("json_number_not_integer",
                   "Request numbers are integers only.")


def parse_json_bytes(data, limit: int = MAX_INPUT_BYTES) -> dict:
    """Parse one bounded JSON object from bytes, or raise a stable Refusal."""
    if not isinstance(data, (bytes, bytearray)):
        raise _invalid("input_not_bytes", "Input must be bytes.")
    if len(data) > limit:  # before decode, before parse: this is the point
        raise Refusal("REQUEST_TOO_LARGE", "input_bytes",
                      f"Input of {len(data)} bytes exceeds bound {limit}.")
    if not data:
        raise _invalid("empty_input")
    try:
        text = bytes(data).decode("utf-8")  # strict: no BOM, no replacement
    except UnicodeDecodeError as exc:
        raise _invalid("invalid_utf8", "Input is not valid UTF-8.") from exc
    if text.startswith("\ufeff"):
        raise _invalid("invalid_utf8", "A byte-order mark is not accepted.")
    _check_depth(text)
    try:
        value = json.loads(text, object_pairs_hook=_object, parse_int=_int,
                           parse_float=_reject_number,
                           parse_constant=_reject_number)
    except Refusal:
        raise
    except (ValueError, RecursionError) as exc:
        raise _invalid("malformed_json", "Input is not one JSON value.") from exc
    if not isinstance(value, dict):
        raise _invalid("input_not_object", "Top-level JSON must be an object.")
    validate_json_tree(value)  # lone surrogates, which the parser admits
    return value


def read_bounded(stream, limit: int = MAX_INPUT_BYTES) -> bytes:
    """Read at most ``limit + 1`` bytes, so an endless file/pipe is refused
    by the size check rather than buffered whole."""
    data = stream.read(limit + 1)
    if not isinstance(data, (bytes, bytearray)):
        raise _invalid("input_not_bytes", "Input stream must be binary.")
    return bytes(data)
