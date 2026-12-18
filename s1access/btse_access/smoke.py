"""Scripted end-to-end smoke for btse-access/v1.

This is the run an automation caller can execute to prove the access
layer works on their machine: it starts the real server as a
subprocess on a real socket, issues real token files with the operator
CLI, and then drives the reference client through admit -> operator
run_next -> read -> admit + cancel -> audit, plus the two refusals an
agent must understand (operator-only operation, cross-principal
invisibility).  Every step prints one line; any failure exits nonzero.

    python3 -m btse_access smoke --workdir /tmp/btse-smoke

Synthetic fixtures and the fake engine only; nothing leaves the
machine and the workdir is the only thing written.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from btse_s1 import builtin_descriptors, descriptor_infohash

from .client import AccessClient, AccessError


def _run_cli(args, **kwargs):
    proc = subprocess.run(
        [sys.executable, "-m", "btse_access", *args],
        capture_output=True, text=True, **kwargs)
    if proc.returncode != 0:
        raise RuntimeError(f"CLI {args[0]} failed: {proc.stderr.strip()}")
    return proc.stdout


def run_smoke(workdir) -> list[str]:
    workdir = Path(workdir)
    workdir.mkdir(parents=True, mode=0o700, exist_ok=True)
    root = workdir / "store"
    tokens_dir = workdir / "tokens"
    socket_path = workdir / "run" / "btse.sock"
    steps: list[str] = []

    def step(name, fn):
        fn()
        steps.append(name)
        print(f"smoke: ok - {name}")

    alice_file = workdir / "alice.token.json"
    bob_file = workdir / "bob.token.json"
    operator_file = workdir / "operator.token.json"
    _run_cli(["tokens", "issue", "--tokens-dir", str(tokens_dir),
              "--out", str(alice_file), "--subject", "alice",
              "--scopes", "observe,acquire,read,cancel"])
    _run_cli(["tokens", "issue", "--tokens-dir", str(tokens_dir),
              "--out", str(bob_file), "--subject", "bob",
              "--scopes", "observe,read"])
    _run_cli(["tokens", "issue", "--tokens-dir", str(tokens_dir),
              "--out", str(operator_file), "--subject", "operator",
              "--scopes", "read", "--operator"])
    server = subprocess.Popen(
        [sys.executable, "-m", "btse_access", "serve",
         "--root", str(root), "--socket", str(socket_path),
         "--tokens-dir", str(tokens_dir), "--engine", "fake"],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    try:
        deadline = time.time() + 30
        while not socket_path.exists():
            if server.poll() is not None:
                raise RuntimeError("server exited early: "
                                   + (server.stdout.read() or ""))
            if time.time() > deadline:
                raise RuntimeError("server socket never appeared")
            time.sleep(0.05)
        alice = AccessClient(socket_path, alice_file)
        bob = AccessClient(socket_path, bob_file)
        operator = AccessClient(socket_path, operator_file)
        alpha = builtin_descriptors()[0]
        infohash = descriptor_infohash(alpha)
        request = {"schema": "btse-observe-request/v1",
                   "infohash": infohash, "budget_seconds": 30,
                   "idempotency_key": "smoke-1"}

        def _health():
            assert alice.health()["status"] == "ok"
        step("health without a token", _health)
        caps = alice.capabilities()

        def _caps():
            assert caps["engine"] == "fake", caps["engine"]
            assert caps["transport"] == "unix-local"
            assert "EMPTY_SAMPLE" in caps["evidence_levels"]
            assert "global absence" in caps["evidence_levels"]["EMPTY_SAMPLE"]
            assert caps["scopes_held"] == [
                "acquire", "cancel", "observe", "read"]
        step("capabilities tell the truth", _caps)
        admitted = {}

        def _admit():
            admitted.update(alice.admit(request, request_id="smoke-admit"))
            assert admitted["task"]["state"] == "QUEUED"
        step("admit (alice, observe scope)", _admit)
        task_id = admitted["task"]["task_id"]

        def _operator_gate():
            try:
                alice.run_next()
            except AccessError as err:
                assert err.code == "OPERATOR_REQUIRED", err
                return
            raise AssertionError("principal token ran the worker")
        step("run_next refused for a principal token", _operator_gate)

        def _run():
            task = operator.run_next()
            assert task and task["task_id"] == task_id, task
            assert task["state"] == "VERIFIED", task["state"]
        step("operator run_next completes the task", _run)

        def _read():
            read = alice.read(task_id)
            assert read["state"] == "VERIFIED"
            assert read["result"]["evidence_level"] in (
                "PEERS_SEEN", "METADATA_VERIFIED", "EMPTY_SAMPLE")
        step("read back the verified observation", _read)

        second = alice.admit({**request, "idempotency_key": "smoke-2"})

        def _cancel():
            cancelled = alice.cancel(second["task"]["task_id"])
            assert cancelled["state"] == "CANCELLED"
        step("admit + cancel path", _cancel)

        def _audit():
            events = alice.audit()
            actions = {e["action"] for e in events}
            assert {"admit", "cancel"} <= actions, actions
        step("audit read shows the caller's own events", _audit)

        def _isolation():
            try:
                bob.read(task_id)
            except AccessError as err:
                assert err.code == "NOT_FOUND", err
                return
            raise AssertionError("bob read alice's task")
        step("cross-principal read is NOT_FOUND", _isolation)
    finally:
        server.terminate()
        try:
            server.wait(timeout=10)
        except subprocess.TimeoutExpired:
            server.kill()
    print(f"smoke: PASS ({len(steps)} steps)")
    return steps


def main(argv=None) -> int:
    import argparse
    parser = argparse.ArgumentParser(prog="btse-access-smoke")
    parser.add_argument("--workdir", default=None)
    args = parser.parse_args(argv)
    workdir = args.workdir or tempfile.mkdtemp(prefix="btse-smoke-")
    try:
        run_smoke(workdir)
    except Exception as exc:
        print(f"smoke: FAIL - {type(exc).__name__}: {exc}")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
