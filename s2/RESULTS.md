# BTSE S2 spike — results

2026-12-17, libtorrent **2.0.10.0** (Ubuntu `python3-libtorrent
2.0.10-1.1build2`), isolated user+network namespace, loopback only,
generated fixture only (16 MiB, 1024×16 KiB pieces, metadata 20,584 B,
generated infohash `3afdc611c…f38f96f6`). Evidence tier: L1 isolated,
packet-level witness (AF_PACKET on lo, 0 drops every run) + libtorrent
counters/alerts both sides. No GitHub writes, no Actions, no real
DHT/swarm/VPN/tracker/content, no external artifact touched.

## Verdict, split honestly

**TCP/BEP9 half: PROVEN at this tier.** Given a known peer endpoint,
libtorrent 2.0.10 fetches and verifies BEP9 metadata with zero payload
requested, zero payload transferred either way, and nothing written to disk,
using the candidate configuration below. Repeated twice, plus variants and
an unprotected control that the witness caught red-handed.

**DHT half: NOT_RUN — venue blocker, not a libtorrent result.** In this VM
an ordinary (unconnected) UDP `sendto` to loopback — the datagram path
DHT needs — returns
`EPERM` (errno 1), IPv4 and IPv6, inside the isolated namespace *and* in the
host namespace, while TCP loopback works (`results/udp-diagnostic*.json`;
seccomp filters are present). Both DHT scenarios therefore produced **zero
UDP packets** — including the unprotected control, whose seeder auto-announce,
explicit `dht_announce`, and the probe's `dht_get_peers` all put nothing on
the wire (`dht_nodes=0`, DHT byte counters 0 everywhere). Zero announces in
a venue where announces are impossible proves nothing, so no DHT claim is
made. No workaround was attempted; the restriction is the platform's.

**So the S2 question is half answered.** "No payload / no payload upload"
is proven for the peer connection. "No announce / no DHT store" remains
UNKNOWN until the same harness runs in a UDP-capable isolated venue (e.g. a
local dev box or private runner with loopback UDP, owner-approved; the
scenario, witness and parsers are ready and unit-tested).

## Candidate configuration that worked

Session: loopback/vantage bind only, `dht_bootstrap_nodes=""` in isolation,
LSD/UPnP/NAT-PMP off, uTP off (see limits), `dht_read_only=True` intended
for the DHT run (untested), and — learned from the inbound test —
`enable_incoming_tcp=False` plus prompt torrent removal after metadata.

Torrent flags: `default_flags & ~paused | upload_mode |
default_dont_download | disable_dht | disable_lsd | disable_pex`, added by
infohash only, then `connect_peer` to the endpoint.

Observed, both candidate runs (`direct-candidate-1`,
`direct-candidate-2-long-linger`, 80 s linger):

- Metadata in ~0.6 s; raw info bytes 20,584, **SHA-1 equals the generated
  infohash** (verified by the harness with hashlib, not libtorrent's say-so).
- Wire, probe→seeder: handshake + extended handshake + 2 `ut_metadata`
  requests = 313 bytes total. **No `interested`, no `request`, no `have`.**
- Wire, seeder→probe: `have_all`, `unchoke`, extended handshake, 2
  `ut_metadata` data blocks (16,384 + 4,200). **Zero `piece` messages**,
  despite the seeder unchoking the probe — the probe simply never asks.
- Counters both sides: payload download/upload = 0/0 on torrent and session;
  file priorities `[0]`, `total_wanted=0`, state `finished`; probe save dir
  empty. Tracker/DHT byte counters 0 (DHT part vacuous here, see above).
- 80 s linger: no payload, no requests, no PEX message. The seeder did
  reconnect once to the probe's listen port; probe answered `have_none` +
  extended handshake (286 B) and nothing more.

## Variants and controls (where it could fail, and did/didn't)

| Run | Outcome |
|---|---|
| `upload_mode` alone | Metadata OK, 0 payload/requests. But priorities stay `[4]`, `total_wanted`=16 MiB, state `downloading` — one flag away from downloading; not sufficient alone as policy. |
| `default_dont_download` alone | Metadata OK, 0 payload/requests, priorities `[0]`, `finished`. Clean. |
| `stop_when_ready` alone | **Fails the job**: torrent pauses immediately, zero packets, no metadata in 25 s. Exclude from probe config. |
| Candidate (combined) | As above, ×2. Belt and braces is free here. |
| Unprotected control | Witness saw `interested`, 1024 `request`s (16,777,216 B asked), 1024 `piece` messages (16,777,216 B payload), `allowed_fast`×5, file on disk. The witness can detect exactly what the candidate must not do. |
| Third party connects to probe | **Probe served the full metadata** (20,972 B, `ut_metadata` data ×2) to an inbound peer; payload upload still 0 (it has no pieces). "No upload" is false for metadata if the listen port accepts peers. |
| Same, `enable_incoming_tcp=False` | Inbound handshake gets 0 bytes back; third party never gets metadata. This belongs in the probe configuration, with immediate torrent removal after metadata as the second layer. |
| DHT candidate / DHT control | NOT_RUN (zero UDP possible). One usable observation: with DHT enabled in the session, the `disable_dht` candidate torrent did **not** send the BitTorrent `port` (DHT-port) message to the seeder, while the unprotected control did — consistent with `disable_dht` detaching the torrent from DHT, but not a substitute for the announce/store witness. |

Traps recorded for the implementer:

- `torrent_status.announcing_to_dht` read `True` even with `disable_dht`
  and DHT off. Do not use it as evidence of anything; the packet witness is
  the evidence.
- The extended handshake still *advertises* `ut_pex` despite `disable_pex`
  (no PEX message was observed, but connections here were short-lived; PEX
  over a long-lived connection is not strongly tested).
- Default `dht_bootstrap_nodes` is `dht.libtorrent.org:25401` and default
  `max_metadata_size` is 30 MiB — both must be set explicitly by policy in
  the product, never inherited.

## What remains UNKNOWN

1. **All DHT behaviour**: does `session.dht_get_peers()` + `disable_dht`
   torrent + `dht_read_only=True` emit zero `announce_peer`, store nothing,
   and serve no `values`? Does `dht_read_only` actually set `ro=1` and
   suppress storage in 2.0.10? Does a tiny private DHT even return peers
   reliably? NOT_RUN.
2. uTP and protocol encryption (both off here so the witness could parse;
   flags are transport-independent in design, unproven in fact). A rerun
   should include a uTP/encrypted variant judged by counters + byte totals.
3. Hostile/cooperative diversity: one cooperative libtorrent seeder, single
   file. Unsolicited piece data, `allowed_fast` pressure, multi-peer,
   non-libtorrent peers, huge/lying metadata — untested.
4. LSD/UPnP/NAT-PMP off-switches: set explicitly, but their traffic is UDP,
   so this venue cannot prove the switches work.
5. Long-duration behaviour beyond 80 s, and any version other than 2.0.10.0.
   Pin the version and record it per observation (design §6 already says so).

## Implication for the PEERS_SEEN fallback (design §2)

Neither triggered nor cleared. The metadata half no longer needs the
fallback *on payload grounds*: if BTSE has an endpoint, BEP9 metadata can be
fetched without payload or payload upload, provided incoming TCP is off and
the torrent is removed promptly. But the design's condition was "no
announce, no store, no payload, no upload … proven with a packet-level
witness", and announce/store are unproven. Note the fallback itself is not
free of the same unknown: `PEERS_SEEN` still requires DHT `get_peers`, whose
read-only character is exactly what is NOT_RUN.

Recommended posture until the DHT rerun: keep the contract as designed
(it survives either outcome), do not promise read-only metadata, and make
the UDP-capable isolated rerun of `dht-candidate` + `dht-control` (plus a
uTP/encryption variant) the gating item for `METADATA_VERIFIED` in the
probe intent. If that rerun shows any `announce_peer` or served `values`
from the probe, the designed fallback applies: probe stops at `PEERS_SEEN`
(assuming `get_peers` itself is clean) and metadata moves inside the
acquisition intent.

## Runs

`results/`: direct-upload-mode, direct-dont-download,
direct-stop-when-ready, direct-candidate-1, direct-candidate-2-long-linger,
direct-control-unprotected, incoming-third-party, incoming-no-incoming-tcp,
dht-candidate-1 (NOT_RUN venue evidence), dht-control-unprotected (same),
udp-diagnostic{,-host-namespace}, witness-parser-unit-test.txt. Each JSON
carries isolation proof, exact settings/flags, phases, alerts, counters,
and parsed packet summaries. Setup and commands: `README.md`.
