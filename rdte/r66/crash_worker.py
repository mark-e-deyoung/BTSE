#!/usr/bin/env python3
"""Intentional kill-point for owned generated-only R65 local-peer LRO.

No real provider, remote network, credentials, production data or native guest.
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import time

from rdte.r65.test_full_transfer import fixture_files, run_loopback


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--marker", type=Path, required=True)
    args = parser.parse_args()
    if os.environ.get("BTSE_R66_GENERATED_ONLY") != "1":
        raise RuntimeError("R66 generated-only gate refused")
    if not args.root.is_absolute() or not args.root.is_dir() or not args.marker.is_absolute():
        raise RuntimeError("R66 fixture location refused")
    def stop_after_native_piece(current: int, total: int):
        if current < 1:
            return
        if current >= total:
            raise RuntimeError("R66_PARTIAL_IN_FLIGHT_EVIDENCE_MISSING")
        # The file records a real read of libtorrent's piece availability
        # before this worker is deliberately terminated by its owning parent.
        with args.marker.open("x", encoding="utf-8") as file:
            file.write(json.dumps({"seen_pieces":current, "total_pieces":total,
                                   "classification":"GENERATED_ONLY_KILL_POINT"})+"\n")
            file.flush()
            os.fsync(file.fileno())
        while True:
            time.sleep(.2)
    run_loopback(args.root,fixture_files(),on_progress=stop_after_native_piece,
                 fixture_upload_limit=32*1024)
    raise RuntimeError("Kill-point unexpectedly returned normally")


if __name__ == "__main__":
    main()
