"""Local operator CLI: stdin/file JSON in, JSON out, nothing else.

No listener and no credentials.  ``--principal``/``--scopes`` are an
unauthenticated local simulation of the in-process objects, useful for
exercising ownership logic; anyone who can run this command can name any
principal, so it is not an auth boundary.  The vantage and fixtures are the
labelled synthetic ones; the engine refuses unless ``--engine fake``.
"""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone

from ._s0 import Principal, Refusal, parse_timestamp
from .fixtures import builtin_descriptors, descriptor_infohash, synthetic_vantage
from .json_input import read_bounded
from .service import LocalService


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="btse-s1", description="BTSE S1 local synthetic input+queue (L0)")
    parser.add_argument("--root", required=True, help="dedicated private store directory")
    parser.add_argument("--engine", choices=("refusing", "fake"), default="refusing")
    parser.add_argument("--now", help="frozen UTC instant, e.g. 2026-12-17T10:00:00Z")
    sub = parser.add_subparsers(dest="command", required=True)

    def principal_args(command):
        command.add_argument("--principal", required=True)
        command.add_argument("--scopes", default="",
                             help="comma-separated: observe,acquire,read,cancel")
        return command

    admit = principal_args(sub.add_parser("admit", help="admit one JSON request"))
    admit.add_argument("--input", default="-", help="JSON file, or - for stdin")
    for name in ("read", "cancel"):
        principal_args(sub.add_parser(name)).add_argument("--task-id", required=True)
    for name in ("queue", "audit"):
        command = principal_args(sub.add_parser(name))
        command.add_argument("--limit", type=int, default=100)
        command.add_argument(
            "--after", help="page cursor: last task_id (queue) or "
                            "event_id (audit) of the previous page")
    sub.add_parser("run-next", help="operator: run the earliest queued task")
    sub.add_parser("capabilities")
    sub.add_parser("fixtures", help="print synthetic descriptors and infohashes")
    return parser


def main(argv=None, stdin=None, stdout=None, stderr=None) -> int:
    stdout = stdout or sys.stdout
    stderr = stderr or sys.stderr
    args = _parser().parse_args(argv)
    try:
        now = parse_timestamp(args.now, "now") if args.now \
            else datetime.now(timezone.utc)
        descriptors = builtin_descriptors()
        if args.command == "fixtures":
            result = [{"fixture_id": d["fixture_id"],
                       "infohash": descriptor_infohash(d), "descriptor": d}
                      for d in descriptors]
            print(json.dumps(result, indent=2, sort_keys=True), file=stdout)
            return 0
        with LocalService(args.root, vantages=[synthetic_vantage(now)],
                          descriptors=descriptors, clock=lambda: now,
                          engine=args.engine) as service:
            if args.command == "capabilities":
                result = service.capabilities()
            elif args.command == "run-next":
                result = {"task": service.run_next()}
            else:
                scopes = {s for s in args.scopes.split(",") if s}
                principal = Principal(args.principal, scopes)
                if args.command == "admit":
                    if args.input == "-":
                        stream = stdin if stdin is not None else sys.stdin.buffer
                        data = read_bounded(stream)
                    else:
                        try:
                            with open(args.input, "rb") as handle:
                                data = read_bounded(handle)
                        except OSError as exc:
                            raise Refusal("INVALID_REQUEST", "input_unreadable",
                                          "The input file could not be read.") from exc
                    result = service.admit_bytes(principal, data)
                elif args.command == "read":
                    result = service.read(principal, args.task_id)
                elif args.command == "cancel":
                    result = service.cancel(principal, args.task_id)
                elif args.command == "queue":
                    result = {"queue": service.queue(principal, args.limit,
                                                 after=args.after)}
                else:
                    result = {"audit": service.audit(principal, args.limit,
                                                 after=args.after)}
    except Refusal as refusal:
        print(json.dumps({"refusal": refusal.as_dict()}, sort_keys=True), file=stderr)
        return 2
    print(json.dumps(result, indent=2, sort_keys=True), file=stdout)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
