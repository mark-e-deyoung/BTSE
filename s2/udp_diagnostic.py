#!/usr/bin/env python3
"""Why did the private DHT produce zero packets? Plain-socket diagnostic,
run inside the same isolated namespace (loopback only). No workaround is
attempted: this only records what an ordinary UDP/TCP socket gets."""
import errno, json, socket, sys

out = {"interfaces": sorted(n for _, n in socket.if_nameindex())}

srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
srv.bind(("127.0.0.1", 41099))
out["udp_bind_loopback"] = "ok"
c = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
try:
    n = c.sendto(b"dht-diagnostic", ("127.0.0.1", 41099))
    out["udp_sendto_loopback"] = f"ok ({n} bytes)"
except OSError as e:
    out["udp_sendto_loopback"] = {
        "errno": e.errno, "errorcode": errno.errorcode.get(e.errno),
        "message": str(e)}
c.close(); srv.close()

s6 = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
s6.bind(("::1", 41099))
c6 = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
try:
    n = c6.sendto(b"dht-diagnostic", ("::1", 41099))
    out["udp6_sendto_loopback"] = f"ok ({n} bytes)"
except OSError as e:
    out["udp6_sendto_loopback"] = {
        "errno": e.errno, "errorcode": errno.errorcode.get(e.errno),
        "message": str(e)}
c6.close(); s6.close()

t = socket.socket(); t.bind(("127.0.0.1", 0)); t.listen(1)
p = t.getsockname()[1]
cc = socket.create_connection(("127.0.0.1", p), timeout=2)
cc.sendall(b"tcp-ok")
a, _ = t.accept()
out["tcp_loopback"] = a.recv(99).decode()
cc.close(); a.close(); t.close()

status = open("/proc/self/status").read()
out["seccomp"] = [l for l in status.splitlines() if l.startswith("Seccomp")]
print(json.dumps(out, indent=2))
if len(sys.argv) > 1:
    json.dump(out, open(sys.argv[1], "w"), indent=2)
