"""Operator CLI for btse-access/v1: serve, tokens, call, smoke.

The token secret is written only into the client token file (0600).
It is never printed, never taken from argv, and never logged.

    python3 -m btse_access tokens issue --tokens-dir D --out alice.json \
        --subject alice --scopes observe,acquire,read,cancel
    python3 -m btse_access serve --root STORE --socket run/btse.sock \
        --tokens-dir D --engine fake
    python3 -m btse_access call --socket run/btse.sock \
        --token alice.json --op capabilities
    python3 -m btse_access smoke --workdir /tmp/btse-smoke
"""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone

from ._s1 import builtin_descriptors, synthetic_vantage
from . import tokens as token_layer
from .client import AccessClient, AccessError
from .errors import AccessRefusal
from .server import AccessServer


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="btse-access",
        description="BTSE local access layer for automation and agents "
                    "(L0, Unix socket only, fake/refusing engine)")
    sub = parser.add_subparsers(dest="command", required=True)

    serve = sub.add_parser("serve", help="run the access server (foreground)")
    serve.add_argument("--root", required=True)
    serve.add_argument("--socket", required=True)
    serve.add_argument("--tokens-dir", required=True)
    serve.add_argument("--engine", choices=("refusing", "fake", "libtorrent"),
                       default="fake")
    serve.add_argument("--engine-config",
                       help="JSON binding table for --engine libtorrent: "
                            "{bindings: {synthetic_infohash: "
                            "{torrent_infohash, dht_nodes: [[ip, port]]}}, "
                            "listen_port, save_root}")

    tokens = sub.add_parser("tokens", help="operator token commands")
    tsub = tokens.add_subparsers(dest="token_command", required=True)
    issue = tsub.add_parser("issue")
    issue.add_argument("--tokens-dir", required=True)
    issue.add_argument("--out", required=True,
                       help="client token file to write (0600)")
    issue.add_argument("--subject", required=True)
    issue.add_argument("--scopes", default="read",
                       help="comma-separated: observe,acquire,read,cancel")
    issue.add_argument("--operator", action="store_true")
    issue.add_argument("--ttl-hours", type=float, default=24.0)
    revoke = tsub.add_parser("revoke")
    revoke.add_argument("--tokens-dir", required=True)
    revoke.add_argument("--token-id", required=True)
    listing = tsub.add_parser("list")
    listing.add_argument("--tokens-dir", required=True)

    call = sub.add_parser("call", help="one reference-client call")
    call.add_argument("--socket", required=True)
    call.add_argument("--token", help="client token file (omit for health)")
    call.add_argument("--op", required=True)
    call.add_argument("--params", default="{}",
                      help="JSON object of operation params")
    call.add_argument("--request-id")

    smoke = sub.add_parser("smoke", help="scripted end-to-end smoke")
    smoke.add_argument("--workdir", default=None)
    return parser


def main(argv=None) -> int:
    args = _parser().parse_args(argv)
    try:
        if args.command == "tokens":
            if args.token_command == "issue":
                scopes = {s for s in args.scopes.split(",") if s}
                summary = token_layer.issue(
                    args.tokens_dir, args.out, args.subject, scopes,
                    operator=args.operator, ttl_hours=args.ttl_hours)
                print(json.dumps(summary, indent=2, sort_keys=True))
                return 0
            if args.token_command == "revoke":
                revoked = token_layer.revoke(args.tokens_dir, args.token_id)
                print(json.dumps({"token_id": args.token_id,
                                  "revoked": revoked}))
                return 0
            print(json.dumps(token_layer.list_records(args.tokens_dir),
                             indent=2, sort_keys=True))
            return 0
        if args.command == "serve":
            now = datetime.now(timezone.utc)
            engine_obj = None
            if args.engine == "libtorrent":
                if not args.engine_config:
                    raise SystemExit("btse-access: --engine libtorrent "
                                     "requires --engine-config")
                from .libtorrent_engine import LibtorrentEngine
                engine_obj = LibtorrentEngine.from_config(args.engine_config)
            server = AccessServer(
                args.root, args.socket, args.tokens_dir,
                vantages=[synthetic_vantage(now)],
                descriptors=builtin_descriptors(), engine=args.engine,
                engine_obj=engine_obj)
            print(f"btse-access: serving on {args.socket} "
                  f"(engine={args.engine}, transport=unix-local)",
                  file=sys.stderr)
            try:
                server.serve_forever()
            except KeyboardInterrupt:
                server.close()
            return 0
        if args.command == "call":
            client = AccessClient(args.socket, args.token)
            result = client.call(args.op, json.loads(args.params),
                                 request_id=args.request_id,
                                 auth=args.token is not None)
            print(json.dumps(result, indent=2, sort_keys=True, default=str))
            return 0
        if args.command == "smoke":
            from .smoke import main as smoke_main
            return smoke_main(["--workdir", args.workdir]
                              if args.workdir else [])
    except (AccessRefusal, AccessError) as refusal:
        print(json.dumps(refusal.as_dict(), indent=2, sort_keys=True),
              file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
