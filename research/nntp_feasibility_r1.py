"""Generated-fixture NNTP discovery screening; no external connections."""
import collections, json, random, re, socket, socketserver, sys, threading, time
from concurrent.futures import ThreadPoolExecutor

TOKEN = re.compile(r'https://example\.invalid/releases/[a-z0-9-]+')
N = 240
class Handler(socketserver.StreamRequestHandler):
    def handle(self):
        self.request.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        def send(s): self.wfile.write((s + "\r\n").encode())
        def multi(code, lines):
            send(code)
            for x in lines: send("." + x if x.startswith(".") else x)
            send(".")
        send("201 generated fixture; read only")
        while True:
            raw = self.rfile.readline(512)
            if not raw: return
            cmd = raw.decode().strip().split(" ")
            op = cmd[0]
            rows = self.server.rows
            if op == "CAPABILITIES":
                multi("101 capabilities", ["VERSION 2", "READER", "OVER", "LIST ACTIVE"])
            elif op == "LIST" and cmd[1:] == ["ACTIVE"]:
                multi("215 list", [f"example.announce {len(rows)} 1 n"])
            elif op == "GROUP" and cmd[1:] == ["example.announce"]:
                send(f"211 {len(rows)} 1 {len(rows)} example.announce")
            elif op == "OVER" and cmd[1:] == [f"1-{len(rows)}"]:
                multi("224 overview", [f"{i}\t{r['subject']}\tfixture@example.invalid\tThu, 01 Jan 2026 00:00:00 +0000\t<{r['id']}@example.invalid>\t\t{len(r['body'])}\t1" for i,r in enumerate(rows,1)])
            elif op in ("BODY", "HEAD", "STAT") and len(cmd)==2 and cmd[1].isdigit():
                i=int(cmd[1])
                if not 1<=i<=len(rows): send("423 no article"); continue
                r=rows[i-1]
                if op=="BODY": multi("222 body", r["body"].splitlines())
                elif op=="HEAD": multi("221 head", ["Subject: "+r["subject"], "X-Reference: "+r["header"]])
                else: send(f"223 {i} <{r['id']}@example.invalid>")
            elif op=="QUIT": send("205 closing"); return
            else: send("500 unsupported")
class Server(socketserver.ThreadingTCPServer):
    daemon_threads=True
    allow_reuse_address=True
class Client:
    def __init__(self, address):
        self.s = socket.create_connection(address, timeout=5)
        self.s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        self.f = self.s.makefile("rb")
        self.rx = self.tx = self.commands = 0
        assert self.line().startswith("201")
    def line(self):
        b=self.f.readline(65537)
        assert b.endswith(b"\r\n") and len(b)<=65536
        self.rx+=len(b)
        return b[:-2].decode()
    def cmd(self, cmd, code, multi=False):
        b=(cmd+"\r\n").encode()
        self.s.sendall(b); self.tx+=len(b); self.commands+=1
        status=self.line(); assert status.startswith(str(code)+" "), (cmd,status)
        if not multi: return status
        lines=[]
        while True:
            line=self.line()
            if line==".": return lines
            lines.append(line[1:] if line.startswith("..") else line)
    def close(self):
        self.cmd("QUIT",205); self.f.close(); self.s.close()
def fixture(seed, signal):
    rng=random.Random(seed)
    rows=[]
    for i in range(N):
        relevant=rng.random()<.30
        ref=f"https://example.invalid/releases/pkg-{i%71}" if relevant else ""
        placement=rng.choice(["subject","header","body"])
        hinted=rng.random() < (signal if relevant else .15)
        subject=("Release " if hinted else "Discussion ")+str(i)
        if relevant and placement=="subject": subject+=" "+ref
        header=ref if placement=="header" else ""
        body=("Generated announcement\n"+(ref if placement=="body" else "")+"\n"+"x"*rng.choice([128,1024,4096]))
        rows.append(dict(id=f"seed-{seed}-{i}",subject=subject,header=header,body=body,ref=ref))
    return rows
def trial(rows,mode):
    with Server(("127.0.0.1",0),Handler) as server:
        server.rows=rows
        t=threading.Thread(target=server.serve_forever,kwargs={"poll_interval":.01},daemon=True);t.start()
        started=time.monotonic()
        c=Client(server.server_address)
        assert "OVER" in c.cmd("CAPABILITIES",101,True)
        assert len(c.cmd("LIST ACTIVE",215,True))==1
        c.cmd("GROUP example.announce",211)
        overview=c.cmd(f"OVER 1-{len(rows)}",224,True)
        refs=set(); observations=set()
        for line in overview:
            fields=line.split("\t"); assert len(fields)==8
            i=int(fields[0]); subj=fields[1]; mid=fields[4]
            found=set(TOKEN.findall(subj))
            if mode=="head" or mode=="all" or (mode=="adaptive" and subj.startswith("Release ")):
                found.update(TOKEN.findall("\n".join(c.cmd(f"HEAD {i}",221,True))))
            if mode=="all" or (mode=="adaptive" and subj.startswith("Release ")):
                found.update(TOKEN.findall("\n".join(c.cmd(f"BODY {i}",222,True))))
            refs.update(found); observations.update((mid,x) for x in found)
        c.cmd("STAT 999999",423)
        c.close(); elapsed=time.monotonic()-started
        server.shutdown();t.join()
    truth={r["ref"] for r in rows if r["ref"]}
    obs_truth={(f"<{r['id']}@example.invalid>",r["ref"]) for r in rows if r["ref"]}
    assert refs<=truth and observations<=obs_truth
    if mode=="all": assert refs==truth and observations==obs_truth
    return dict(mode=mode,refs=len(refs),truth=len(truth),obs=len(observations),obs_truth=len(obs_truth),bytes=c.rx+c.tx,commands=c.commands,seconds=round(elapsed,4),recall=len(refs)/len(truth),obs_recall=len(observations)/len(obs_truth))
def main():
    signal=float(sys.argv[1])
    results=[]
    for seed in range(5):
        rows=fixture(seed,signal)
        with ThreadPoolExecutor(max_workers=4) as pool:
            cases=list(pool.map(lambda mode: trial(rows,mode),["overview","head","adaptive","all"]))
        baseline=next(c for c in cases if c["mode"]=="all")
        for c in cases:
            c["seed"]=seed; c["signal"]=signal
            c["byte_fraction"]=c["bytes"]/baseline["bytes"]
            results.append(c)
            print("TRIAL "+json.dumps(c,sort_keys=True),flush=True)
    for mode in ["overview","head","adaptive","all"]:
        cells=[c for c in results if c["mode"]==mode]
        print("SUMMARY "+json.dumps(dict(signal=signal,mode=mode,n=len(cells),mean_recall=sum(c["recall"] for c in cells)/len(cells),mean_obs_recall=sum(c["obs_recall"] for c in cells)/len(cells),mean_byte_fraction=sum(c["byte_fraction"] for c in cells)/len(cells),mean_bytes=sum(c["bytes"] for c in cells)/len(cells)),sort_keys=True),flush=True)
    print("NNTP_SYNTHETIC_SCREEN_PASS",flush=True)
if __name__=="__main__": main()
