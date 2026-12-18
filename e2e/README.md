# BTSE engine end-to-end proof (RDTE, synthetic, loopback-only)

The real libtorrent engine adapter (`s1access/btse_access/
libtorrent_engine.py`) driven through the local access layer, proven
end to end on a free public GitHub Actions runner. Everything runs
inside one isolated network namespace (`e2e/run_isolated.sh`); the
driver re-verifies isolation itself and refuses to create any
libtorrent session if the check fails. There is no host-network
fallback.

Topology (all namespace-local libtorrent nodes):

- **seeder** (port 41001) and **witness** (41002): a local DHT; the
  seeder serves the generated deterministic 16 MiB fixture and
  announces it to that DHT only.
- **access server** (subprocess, `btse_access serve --engine
  libtorrent`): the adapter's probe session listens on 41003 in the
  protected configuration — read-only DHT, no announce, no store,
  incoming TCP off, `upload_mode` + `default_dont_download`.
- **reference client** drives the Unix-socket API: capabilities →
  admit an observe task for an operator-bound synthetic descriptor
  (plus a negative admission of an unregistered infohash, refused
  `POLICY_BLOCKED`) → operator `run_next` → `read` the observation
  record.
- **querier** (41004): a store check bootstrapped only to the probe;
  a read-only probe stores nothing and serves no values.
- **packet witness** (`e2e/witness.py`, carried from the S2 spike
  harness): AF_PACKET capture parsed for DHT KRPC and BitTorrent
  streams.

Assertions are judged from both sides — the API-visible record
(`METADATA_VERIFIED`, manifest SHA-256 of the raw info bytes equals
the driver's own, geometry matches the fixture, peers returned via
the DHT alert path) and the wire (probe `announce_peer` = 0, every
probe `get_peers` carries `ro=1`, values served by the probe = 0,
piece/request payload bytes on probe flows = 0, capture drops = 0,
non-loopback packets = 0, probe save dir empty). `e2e/verdict.py`
prints the per-assertion table from the result JSON.

Notes on shape:

- The synthetic descriptor is the S1 admission key; the adapter's
  binding table maps its derived infohash to the generated fixture
  torrent. The descriptor's own file list is a synthetic registration
  (bounded by the S1 descriptor contract), not a manifest claim —
  the observation record's metadata comes from the torrent itself,
  which is the point of a real engine.
- The adapter code in this tree is the same file that runs in the
  private development tree; nothing in it is private-only.
- Generated fixture only; no trackers, no public DHT bootstrap
  (`dht_bootstrap_nodes` empty everywhere; the adapter adds only the
  binding's loopback nodes), no real infohashes, no external
  contact. No license is chosen for this repository.
