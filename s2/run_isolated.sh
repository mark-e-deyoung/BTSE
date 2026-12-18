#!/bin/sh
# Run one S2 harness scenario inside a fresh user+network namespace whose
# only interface is loopback. Usage: ./run_isolated.sh <harness.py args...>
# The harness re-verifies isolation itself and refuses to create any
# libtorrent session if the check fails.
set -eu
DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
exec unshare -rn bash -c '
  ip link set lo up
  echo "=== namespace interfaces (netlink) ==="; ip -br addr
  echo "=== namespace routes (all tables) ==="; ip route show table all; ip -6 route show table all
  echo "=== harness ==="
  exec python3 "$1/harness.py" "${@:2}"
' bash "$DIR" "$@"
