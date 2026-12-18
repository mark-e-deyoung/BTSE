#!/usr/bin/env python3
"""Print the per-assertion verdict table for an engine-e2e result JSON.

Usage: verdict.py <result.json>
Exit 0 iff the recorded verdict is PASS.  A missing or unreadable
result is NOT_RUN, never a pass.
"""
import json
import sys


def main():
    try:
        with open(sys.argv[1]) as handle:
            result = json.load(handle)
    except Exception as exc:
        print(f"VERDICT: NOT_RUN (result unreadable: {exc})")
        return 2
    print(f"libtorrent: {result.get('libtorrent_version')}")
    print(f"fixture infohash: "
          f"{result.get('details', {}).get('fixture_infohash')}")
    print(f"synthetic infohash: "
          f"{result.get('details', {}).get('synthetic_infohash')}")
    assertions = result.get("assertions", {})
    for name in sorted(assertions):
        detail = result.get("details", {}).get(name, "")
        print(f"  {'PASS' if assertions[name] else 'FAIL'}  {name}"
              f"{'  -- ' + str(detail) if detail else ''}")
    if result.get("error"):
        print(f"driver error: {result['error']}")
    verdict = result.get("verdict", "NOT_RUN")
    print(f"VERDICT: {verdict} "
          f"({sum(assertions.values())}/{len(assertions)} assertions PASS)")
    return 0 if verdict == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main())
