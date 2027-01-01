#!/usr/bin/env python3
"""Offline unit test of the packet-witness parsers on crafted bytes.
The DHT/UDP parser never saw a real datagram in this venue (UDP send is
EPERM here), so this proves the parser itself before a rerun elsewhere."""
import hashlib, struct, sys
sys.path.insert(0, ".")
from harness import bdecode, summarise_udp, parse_bt_stream

def benc(x):
    if isinstance(x, int): return b"i%de" % x
    if isinstance(x, bytes): return str(len(x)).encode() + b":" + x
    if isinstance(x, list): return b"l" + b"".join(benc(i) for i in x) + b"e"
    if isinstance(x, dict):
        return b"d" + b"".join(benc(k) + benc(v) for k, v in sorted(x.items())) + b"e"
    raise TypeError(x)

ih = hashlib.sha1(b"generated-fixture").digest()
pkts = [
  {"t": 1.0, "proto": 17, "src": "127.0.0.1", "dst": "127.0.0.1", "sport": 41003, "dport": 41002,
   "payload": benc({b"t": b"aa", b"y": b"q", b"q": b"get_peers", b"ro": 1,
                    b"a": {b"id": b"x"*20, b"info_hash": ih}})},
  {"t": 2.0, "proto": 17, "src": "127.0.0.1", "dst": "127.0.0.1", "sport": 41001, "dport": 41002,
   "payload": benc({b"t": b"bb", b"y": b"q", b"q": b"announce_peer",
                    b"a": {b"id": b"y"*20, b"info_hash": ih, b"port": 41001,
                           b"token": b"tok", b"implied_port": 0}})},
  {"t": 3.0, "proto": 17, "src": "127.0.0.1", "dst": "127.0.0.1", "sport": 41002, "dport": 41003,
   "payload": benc({b"t": b"aa", b"y": b"r",
                    b"r": {b"id": b"z"*20, b"token": b"tok",
                           b"values": [b"\x7f\x00\x00\x01\xa0\x29"]}})},
]
s = summarise_udp(pkts, [("p", 0.0)], {41001: "seeder", 41002: "witness", 41003: "probe"}, ih)
m = s["messages"]
assert m[0]["q"] == "get_peers" and m[0]["ro"] == 1 and m[0]["a_info_hash_is_fixture"]
assert m[1]["q"] == "announce_peer" and m[1]["a_port"] == 41001
assert m[2]["y"] == "r" and m[2]["r_values_count"] == 1
# BT stream: handshake + request + piece
stream = b"\x13BitTorrent protocol" + b"\x00"*8 + ih + b"-LT20A0-" + b"0"*12
stream += struct.pack(">IBIII", 13, 6, 0, 0, 16384)
stream += struct.pack(">IBII", 9 + 100, 7, 0, 0) + b"P"*100
bt = parse_bt_stream(stream)
assert bt["message_counts"] == {"request": 1, "piece": 1}, bt
assert bt["requested_payload_bytes"] == 16384 and bt["piece_payload_bytes"] == 100
print("witness parser unit test: PASS")
print("udp counts:", s["counts"])
