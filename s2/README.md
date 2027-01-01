# BTSE S2 spike — isolated libtorrent probe question

2026-12-17. Authorized by the repository owner ("Start S0 and the S2
spike"). Design source: the BTSE thinnest-real-slice design note
§2/§6/§7 L1/§8/§10 S2. Verdict in `RESULTS.md`; raw JSON per run in
`results/`.

Question: can libtorrent fetch BEP9 metadata for a generated torrent with
**no announce, no DHT store, no payload transfer, no upload**?

Short answer: the TCP/BEP9 half is proven in this venue; the DHT half is
**NOT_RUN** because UDP `sendto` is EPERM in this VM (see RESULTS.md). The
harness contains the full private-DHT scenario ready to rerun unchanged in a
UDP-capable isolated venue.

## Environment

- Ubuntu 24.04.5 LTS, Python 3.12.3.
- libtorrent was absent; installed from the distro only:
  `apt-get install -y --no-install-recommends python3-libtorrent`
  → `python3-libtorrent 2.0.10-1.1build2`, `libtorrent-rasterbar2.0t64
  2.0.10-1.1build2` (plus libboost deps). `libtorrent.version` = **2.0.10.0**.
  No wheels/binaries from anywhere else. tcpdump was not installed and was
  not needed (AF_PACKET witness below).

## Isolation (proven before any libtorrent session)

Every run goes through `run_isolated.sh`, which starts a fresh user+network
namespace (`unshare -rn`; plain `--net` cannot raise loopback in this VM),
brings up only `lo`, prints interfaces/routes, then execs the harness.
The harness then **re-verifies isolation itself and refuses to create any
libtorrent session if the check fails** (exit 3):

- netlink interfaces exactly `["lo"]` (`socket.if_nameindex()`);
- no IPv4 default route in `/proc/net/route`; route tables contain only
  `local 127.0.0.0/8 dev lo`, `local ::1 dev lo` (plus lo broadcast);
- TCP connect to documentation-range `192.0.2.1` and `2001:db8::1` fails
  locally with `ENETUNREACH` (101) — with no route nothing is transmitted.

Caveat, stated honestly: `/sys/class/net` still lists the host interface
because sysfs cannot be remounted in the user namespace here; netlink is the
authority and is what libtorrent/the kernel use. No run captured a single
non-loopback packet (`non_loopback_packets: []` in every result), and lo byte
counters start at 0 in each fresh namespace.

Inside isolation every session is additionally: bind `127.0.0.1:<port>` only,
`dht_bootstrap_nodes: ""` (default is `dht.libtorrent.org:25401` — cleared),
LSD/UPnP/NAT-PMP off, uTP off, encryption disabled (plaintext, so the witness
can parse the wire), IP notifier off, no trackers in the fixture. Exact
settings per role are recorded in each result JSON (`session_settings`).

## Fixture (generated only)

Deterministic: `random.Random(20261217).randbytes(16 MiB)`, single file,
16 KiB pieces → 1024 pieces, v1-only, no trackers. Generated infohash
`3afdc611c8b9164e9d9c21a6ba734cbff38f96f6`, metadata 20,584 bytes (two BEP9
blocks), payload large enough that any payload leakage is unmistakable next
to ~21 KB of metadata. Work dirs are deleted after each run; only counter
summaries remain.

## Witness

Packet-level, in-namespace: `AF_PACKET` raw socket on `lo`, outgoing copy
only (loopback delivers a second HOST copy), 16 MiB receive buffer,
`PACKET_STATISTICS` read at the end (**0 drops in every run**). Parsed:

- UDP → DHT KRPC: query type (`get_peers`/`announce_peer`/`find_node`/`ping`),
  `ro` flag, infohash match, `values`/`nodes` in replies, by phase and role.
- TCP → BitTorrent streams reassembled by sequence number: handshake,
  message-id counts, `request` bytes asked for, `piece` payload bytes,
  extended messages incl. `ut_metadata` msg_type/piece/total_size.

Plus libtorrent torrent+session counters and alerts on every side, probe
save-dir listing, and `/proc/net/dev` lo counters. Parser limits: plaintext
TCP only; one connection per port pair assumed (true in these runs); the DHT
parser never saw a real datagram in this venue, so `test_witness_parsers.py`
unit-tests it offline on crafted KRPC/BT bytes (PASS,
`results/witness-parser-unit-test.txt`).

## Scenarios and exact commands

Ports: seeder 41001, witness 41002, probe 41003, querier 41004.
Candidate probe flags (on top of `default_flags` minus `paused`):
`upload_mode,default_dont_download,disable_dht,disable_lsd,disable_pex`.

```sh
CAND=upload_mode,default_dont_download,disable_dht,disable_lsd,disable_pex
# direct-connect BEP9 variants (DHT off both sides)
./run_isolated.sh --scenario direct --name direct-upload-mode \
  --probe-flags upload_mode,disable_dht,disable_lsd,disable_pex \
  --linger 8 --out results/direct-upload-mode.json --workdir .work-a
./run_isolated.sh --scenario direct --name direct-dont-download \
  --probe-flags default_dont_download,disable_dht,disable_lsd,disable_pex \
  --linger 8 --out results/direct-dont-download.json --workdir .work-a
./run_isolated.sh --scenario direct --name direct-stop-when-ready \
  --probe-flags stop_when_ready,disable_dht,disable_lsd,disable_pex \
  --linger 8 --out results/direct-stop-when-ready.json --workdir .work-a
./run_isolated.sh --scenario direct --name direct-candidate-1 \
  --probe-flags $CAND --linger 15 \
  --out results/direct-candidate-1.json --workdir .work-a
./run_isolated.sh --scenario direct --name direct-candidate-2-long-linger \
  --probe-flags $CAND --linger 80 \
  --out results/direct-candidate-2-long-linger.json --workdir .work-a
# unprotected control: witness must see requests + full payload
./run_isolated.sh --scenario direct --name direct-control-unprotected \
  --probe-flags disable_dht,disable_lsd,disable_pex --linger 4 \
  --out results/direct-control-unprotected.json --workdir .work-a
# inbound side of "no upload": third party connects TO the probe
./run_isolated.sh --scenario incoming --name incoming-third-party \
  --probe-flags $CAND --linger 10 \
  --out results/incoming-third-party.json --workdir .work-a
./run_isolated.sh --scenario incoming --name incoming-no-incoming-tcp \
  --probe-no-incoming --probe-flags $CAND --linger 8 \
  --out results/incoming-no-incoming-tcp.json --workdir .work-a
# private DHT (NOT_RUN in this venue: zero UDP possible, see RESULTS.md)
./run_isolated.sh --scenario dht-candidate --name dht-candidate-1 \
  --probe-flags $CAND --linger 20 \
  --out results/dht-candidate-1.json --workdir .work-a
./run_isolated.sh --scenario dht-control --name dht-control-unprotected \
  --probe-flags disable_lsd,disable_pex --linger 15 \
  --out results/dht-control-unprotected.json --workdir .work-a
# venue diagnostic
unshare -rn sh -c 'ip link set lo up; python3 udp_diagnostic.py results/udp-diagnostic.json'
```

The DHT scenario as designed (for the rerun): seeder + witness + probe
(`dht_read_only=True` for the candidate, `dht_announce_interval=10` so an
announce that wants to happen has time to), mutual `add_dht_node`, seeder
torrent DHT-enabled (auto-announce watched for 25 s; explicit seeder-side
`dht_announce` only if auto never appears), probe `session.dht_get_peers()`
only (up to 3 attempts), then candidate torrent + `connect_peer` to the
DHT-returned endpoint, linger, then a fresh querier bootstrapped **only** to
the probe to test whether the probe stored and serves peers (a reply with
`values` from the probe's port). Packet phases separate get_peers from
announce/store. `dht-control` is the same venue with an unprotected,
DHT-enabled probe torrent, so the witness must catch `announce_peer`.

What each setup can and cannot support: direct-connect proves BEP9/payload
behaviour given a known endpoint and says **nothing** about DHT announce or
store. Only the private-DHT scenario can support announce/store claims, and
even it is a 3–4 node loopback DHT, not the public DHT.

## Files

- `harness.py` — all scenarios, isolation self-check, packet witness.
- `run_isolated.sh` — namespace wrapper. `summarise.py` — print a result JSON.
- `udp_diagnostic.py`, `test_witness_parsers.py`
- `results/*.json` — raw counter/packet summaries (generated data only).
- `RESULTS.md` — verdict at exact evidence tier.
