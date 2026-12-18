"""HLIB-shaped local token files for the Stage B access layer.

Shape only -- issuer, subject, audience, scopes, expiry, revocation --
modelled on the local-grant discipline the thinnest-slice design asks
for.  This is a local credential mechanism for testing the access
contract on one machine.  It is **not** HLIB integration (NOT_RUN,
externally owned) and must never be described as such.

Mechanics:
- ``issue`` (operator command) writes a server-side record (0600, in a
  0700 tokens directory) holding only the SHA-256 of the secret, and a
  client token file (0600, wherever the operator puts it) holding the
  secret itself.  The secret never appears in argv, env, logs, or git.
- ``revoke`` replaces the record with a tombstone, so a revoked token
  refuses as AUTH_REVOKED, distinct from a never-known token.
- Verification is constant-shape: unknown id, bad secret, and wrong
  audience all refuse AUTH_INVALID; expiry refuses AUTH_EXPIRED.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets as _secrets
from datetime import datetime, timedelta, timezone
from pathlib import Path

from btse_s1._s0 import format_timestamp, parse_timestamp

from .errors import AccessRefusal

AUDIENCE = "btse-v1"
ISSUER = "btse-local-operator"
RECORD_SCHEMA = "btse-local-token-record/v1"
TOKEN_SCHEMA = "btse-local-token/v1"
SCOPES = ("observe", "acquire", "read", "cancel")


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _write_private(path: Path, payload: dict) -> None:
    path.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
    os.chmod(path.parent, 0o700)
    tmp = path.with_suffix(".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, (json.dumps(payload, indent=2, sort_keys=True) + "\n")
                 .encode("utf-8"))
    finally:
        os.close(fd)
    os.replace(tmp, path)
    os.chmod(path, 0o600)


def _record_path(tokens_dir: Path, token_id: str) -> Path:
    if not token_id or "/" in token_id or "\\" in token_id or \
            token_id in (".", ".."):
        raise AccessRefusal("AUTH_INVALID", "bad_token_id",
                            "The token identifier is not well-formed.")
    return Path(tokens_dir) / f"{token_id}.json"


def issue(tokens_dir, client_path, subject: str, scopes,
          operator: bool = False, ttl_hours: float = 24.0,
          now: datetime | None = None) -> dict:
    """Create a token; returns the client token dict (contains the secret).

    The caller (an operator command) is responsible for the client file;
    this function writes both files and returns the public summary.
    """
    now = now or _now()
    unknown = set(scopes) - set(SCOPES)
    if unknown:
        raise AccessRefusal(
            "INVALID_REQUEST", "unknown_scope",
            f"Unknown scope(s): {', '.join(sorted(unknown))}.")
    if not subject or not isinstance(subject, str):
        raise AccessRefusal("INVALID_REQUEST", "bad_subject",
                            "A subject is required.")
    token_id = "tok-" + _secrets.token_hex(8)
    secret = _secrets.token_hex(32)
    expires = now + timedelta(hours=ttl_hours)
    record = {
        "schema": RECORD_SCHEMA, "token_id": token_id, "issuer": ISSUER,
        "subject": subject, "audience": AUDIENCE,
        "scopes": sorted(set(scopes)), "operator": bool(operator),
        "issued_at": format_timestamp(now),
        "expires_at": format_timestamp(expires),
        "secret_sha256": hashlib.sha256(secret.encode("utf-8")).hexdigest(),
        "revoked": False,
    }
    _write_private(_record_path(tokens_dir, token_id), record)
    token = {
        "schema": TOKEN_SCHEMA, "token_id": token_id, "issuer": ISSUER,
        "subject": subject, "audience": AUDIENCE,
        "scopes": record["scopes"], "operator": bool(operator),
        "expires_at": record["expires_at"], "secret": secret,
    }
    _write_private(Path(client_path), token)
    return {"token_id": token_id, "subject": subject,
            "scopes": record["scopes"], "operator": bool(operator),
            "expires_at": record["expires_at"]}


def revoke(tokens_dir, token_id: str, now: datetime | None = None) -> bool:
    """Tombstone a token record.  True if a live record was revoked."""
    path = _record_path(tokens_dir, token_id)
    if not path.is_file():
        return False
    record = json.loads(path.read_text(encoding="utf-8"))
    if record.get("revoked"):
        return False
    tombstone = {k: record.get(k) for k in
                 ("schema", "token_id", "issuer", "subject", "audience",
                  "scopes", "operator", "issued_at", "expires_at")}
    tombstone["revoked"] = True
    tombstone["revoked_at"] = format_timestamp(now or _now())
    _write_private(path, tombstone)
    return True


def list_records(tokens_dir) -> list[dict]:
    tokens_dir = Path(tokens_dir)
    if not tokens_dir.is_dir():
        return []
    out = []
    for path in sorted(tokens_dir.glob("tok-*.json")):
        try:
            record = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        out.append({k: record.get(k) for k in
                    ("token_id", "subject", "scopes", "operator",
                     "expires_at", "revoked")})
    return out


def verify(tokens_dir, token_id, secret, now: datetime | None = None) -> dict:
    """Resolve a presented (token_id, secret) to its record, or refuse.

    Raises AccessRefusal with AUTH_REQUIRED / AUTH_INVALID /
    AUTH_REVOKED / AUTH_EXPIRED.  The returned record never carries the
    secret or its hash onward.
    """
    if not token_id or not secret or not isinstance(token_id, str) \
            or not isinstance(secret, str):
        raise AccessRefusal("AUTH_REQUIRED", "token_required",
                            "This operation requires a local token.")
    path = _record_path(tokens_dir, token_id)
    if not path.is_file():
        raise AccessRefusal("AUTH_INVALID", "token_not_recognised",
                            "The presented token is not recognised.")
    try:
        record = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise AccessRefusal("AUTH_INVALID", "token_record_unreadable",
                            "The token record cannot be read.") from exc
    if record.get("revoked"):
        raise AccessRefusal("AUTH_REVOKED", "token_revoked",
                            "The presented token was revoked.")
    if record.get("audience") != AUDIENCE:
        raise AccessRefusal("AUTH_INVALID", "wrong_audience",
                            "The token's audience is not btse-v1.")
    digest = hashlib.sha256(secret.encode("utf-8")).hexdigest()
    if not hmac.compare_digest(digest, record.get("secret_sha256", "")):
        raise AccessRefusal("AUTH_INVALID", "secret_mismatch",
                            "The presented secret does not match.")
    expires = parse_timestamp(record["expires_at"], "expires_at")
    if expires <= (now or _now()):
        raise AccessRefusal("AUTH_EXPIRED", "token_expired",
                            "The presented token has expired.")
    return {k: record.get(k) for k in
            ("token_id", "issuer", "subject", "audience", "scopes",
             "operator", "expires_at")}


def load_client_token(path) -> dict:
    """Read a client token file (the caller's own credential)."""
    try:
        token = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise AccessRefusal("AUTH_INVALID", "token_file_unreadable",
                            "The client token file cannot be read.") from exc
    if token.get("schema") != TOKEN_SCHEMA or not token.get("secret"):
        raise AccessRefusal("AUTH_INVALID", "token_file_malformed",
                            "The client token file is not a btse-v1 token.")
    return token
