#!/bin/sh
# Run the engine end-to-end driver inside a fresh user+network namespace
# whose only interface is loopback. Usage: ./run_isolated.sh <driver args...>
# The driver re-verifies isolation itself and refuses to create any
# libtorrent session if the check fails. There is no host-network
# fallback: if the namespace cannot be created, nothing runs.
set -eu
DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
exec unshare -rn bash -c '
  ip link set lo up
  echo "=== namespace interfaces (netlink) ==="; ip -br addr
  echo "=== namespace routes (all tables) ==="; ip route show table all; ip -6 route show table all
  echo "=== driver ==="
  exec python3 "$1/driver.py" "${@:2}"
' bash "$DIR" "$@"
