#!/usr/bin/env python3
"""Native Public Inbox fixture: real NNTP, HTTP and Git, isolated netns."""
import email
from email.message import EmailMessage
from email.policy import SMTP, default
import hashlib
import http.client
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import tempfile
import time
from urllib.parse import quote

OUT=Path("fcde-results")
def run(args,env=None,data=None):
    p=subprocess.run(args,input=data,stdout=subprocess.PIPE,stderr=subprocess.PIPE,env=env,timeout=35)
    if p.returncode:
        raise RuntimeError(f"{args[0]} rc={p.returncode} stdout={p.stdout[-2000:]!r} stderr={p.stderr[-2000:]!r}")
    return p.stdout
def msg(i):
    m=EmailMessage(policy=SMTP)
    m["From"]="Fixture Publisher <author@example.invalid>"
    m["To"]="fixture@example.invalid"
    m["Subject"]=["Astronomy","Astronomie","ดาราศาสตร์"][i%3]+" release "+str(i)
    m["Message-ID"]=f"<fixture-{i:03d}@example.invalid>"
    m["Date"]=f"Thu, 01 Jan 2026 00:{i:02d}:00 +0000"
    m.set_content(f"Generated test publication {i}\nhttps://example.invalid/release/{i:03d}\n")
    return m.as_bytes()
def observed(raw):
    m=email.message_from_bytes(raw,policy=default)
    mid=str(m["Message-ID"]).strip("<>")
    body=m.get_body(preferencelist=("plain",)).get_content().replace("\r\n","\n").strip()
    return mid,hashlib.sha256(body.encode()).hexdigest()
class NNTP:
    def __init__(self,port):
        self.socket=socket.create_connection(("127.0.0.1",port),timeout=4)
        self.f=self.socket.makefile("rb")
        self.sent=self.received=0
        assert self.line().startswith((b"200",b"201"))
    def line(self):
        line=self.f.readline(65537)
        assert 0<len(line)<=65536 and line.endswith(b"\r\n"),line
        self.received+=len(line)
        return line[:-2]
    def command(self,c,code,multi=False):
        data=c.encode()+b"\r\n"
        self.socket.sendall(data)
        self.sent+=len(data)
        status=self.line()
        assert status[:3]==str(code).encode(),(c,status)
        if not multi:return status
        lines=[]
        for _ in range(10000):
            line=self.line()
            if line==b".": return b"\r\n".join(lines)+b"\r\n"
            lines.append(line[1:] if line.startswith(b"..") else line)
        raise AssertionError("multiline limit")
    def close(self):
        self.command("QUIT",205)
        self.f.close()
        self.socket.close()

def port():
    with socket.socket() as s:
        s.bind(("127.0.0.1",0))
        return s.getsockname()[1]
def ready(p,port):
    until=time.monotonic()+12
    while time.monotonic()<until:
        if p.poll() is not None: raise RuntimeError(f"server exited {p.returncode}")
        try:
            with socket.create_connection(("127.0.0.1",port),timeout=.5):return
        except OSError: time.sleep(.1)
    raise RuntimeError("server not ready")
def http_get(port,path):
    c=http.client.HTTPConnection("127.0.0.1",port,timeout=4)
    try:
        c.request("GET",path,headers={"Accept-Encoding":"identity","Connection":"close"})
        r=c.getresponse()
        data=r.read(1024*1024+1)
        assert r.status==200 and len(data)<=1024*1024,(path,r.status,data[:200])
        return data
    finally:c.close()
def snapshot(repo,env,expected,nnport,httpport,logs):
    procs=[]
    try:
        for prog,p in [("public-inbox-nntpd",nnport),("public-inbox-httpd",httpport)]:
            proc=subprocess.Popen([prog,"-W0","-l",f"127.0.0.1:{p}"],env=env,stdout=logs,stderr=logs)
            procs.append(proc)
            ready(proc,p)
        n=NNTP(nnport)
        caps=n.command("CAPABILITIES",101,True)
        g=n.command("GROUP inbox.fixture",211).split()
        count,lo,hi=map(int,g[1:4])
        assert 0<=count<=hi-lo+1 and lo<=hi,(g,expected)
        overview=n.command(f"OVER {lo}-{hi}",224,True)
        ids={line.split(b"\t")[4].decode().strip("<>") for line in overview.splitlines() if line}
        assert ids==set(expected),ids
        # RFC 3977 6.1.1.2: estimate must be >= actual and <= reported range.
        # Preserve provider deviation; identity enumeration is independently checked.
        group_count_conformant=len(ids)<=count<=hi-lo+1
        print("GROUP_COUNT_WITNESS",count,lo,hi,len(ids),group_count_conformant,flush=True)
        nntp={}
        nntp_body_bytes=0
        for mid in sorted(ids):
            raw=n.command(f"ARTICLE <{mid}>",220,True)
            nntp_body_bytes+=len(raw)
            k,d=observed(raw);nntp[k]=d
        n.command("STAT <missing@example.invalid>",430)
        n.command("POST",440)
        n.close()
        http={}
        http_body_bytes=0
        for mid in sorted(ids):
            raw=http_get(httpport,"/fixture/"+quote(mid,safe="@")+"/raw")
            http_body_bytes+=len(raw)
            k,d=observed(raw);http[k]=d
        clone=repo.parent/"clone.git"
        if clone.exists():
            run(["git","--git-dir="+str(clone),"fetch","origin","+refs/heads/*:refs/heads/*"],env)
        else:
            run(["git","clone","--bare","--no-hardlinks",repo.as_uri(),str(clone)],env)
        git={}
        git_body_bytes=0
        for line in run(["git","--git-dir="+str(clone),"ls-tree","-r","HEAD"],env).splitlines():
            meta,path=line.split(b"\t",1)
            if meta.split()[1]!=b"blob":continue
            raw=run(["git","--git-dir="+str(clone),"cat-file","blob",meta.split()[2].decode()],env)
            git_body_bytes+=len(raw)
            k,d=observed(raw);git[k]=d
        assert nntp==http==git==expected,(nntp,http,git,expected)
        return {"messages":len(expected),"nntp_application_bytes":n.sent+n.received,
                "nntp_article_bytes":nntp_body_bytes,"http_response_body_bytes":http_body_bytes,
                "git_decoded_blob_bytes":git_body_bytes,
                "group_count":count,"group_count_conformant":group_count_conformant,"low":lo,"high":hi,"overview_ids":len(ids),"post_denied":True,"missing_stat_430":True,
                "payload_digest":hashlib.sha256(json.dumps(expected,sort_keys=True).encode()).hexdigest(),
                "capabilities":caps.decode(errors="replace").splitlines()}
    finally:
        for p in procs:
            if p.poll() is None:p.terminate()
            try:p.wait(timeout=4)
            except subprocess.TimeoutExpired:p.kill();p.wait()
def main():
    assert {x["ifname"] for x in json.loads(run(["ip","-j","link","show"]))}=={"lo"}
    assert not json.loads(run(["ip","-j","route","show"]))
    OUT.mkdir(exist_ok=True)
    package=run(["dpkg-query","-W","-f=${Package} ${Version}\\n","public-inbox","libpublicinbox-perl","libdbd-sqlite3-perl","libplack-perl"]).decode()
    print("PACKAGES",package,flush=True)
    with tempfile.TemporaryDirectory(prefix="fcde-public-inbox-") as tmp:
        root=Path(tmp);repo=root/"inbox.git";config=root/"config"
        env=dict(os.environ,HOME=str(root),PI_CONFIG=str(config),GIT_CONFIG_NOSYSTEM="1",
                 GIT_AUTHOR_NAME="Fixture",GIT_AUTHOR_EMAIL="fixture@example.invalid",
                 GIT_COMMITTER_NAME="Fixture",GIT_COMMITTER_EMAIL="fixture@example.invalid",
                 ORIGINAL_RECIPIENT="fixture@example.invalid",PI_EMERGENCY=str(root/"emergency"))
        nnport,httpport=port(),port()
        assert nnport!=httpport
        logpath=OUT/"native-daemon.log"
        try:
            run(["public-inbox-init","-V1","-L","basic","--newsgroup","inbox.fixture","fixture",str(repo),
                 f"http://127.0.0.1:{httpport}/fixture/","fixture@example.invalid"],env)
            run(["git","config","-f",str(config),"publicinboxmda.spamcheck","none"],env)
            expected={}
            results=[]
            with logpath.open("wb") as logs:
                for start,end in [(0,9),(9,12)]:
                    for i in range(start,end):
                        data=msg(i)
                        run(["public-inbox-mda","--no-precheck"],env,data)
                        k,d=observed(data);expected[k]=d
                    run(["public-inbox-index",str(repo)],env)
                    results.append(snapshot(repo,env,expected,nnport,httpport,logs))
            result={"package_versions":package,"format":"v1-basic","same_corpus_verified":True,
                    "epochs":results,"network_interfaces":["lo"],"external_traffic":False,
                    "notes":"HTTP body and Git decoded blob sizes are not wire-byte measurements; NNTP application byte count includes commands and responses. Git local file transport; server restart between append epochs."}
            (OUT/"native.json").write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
            print("NATIVE",json.dumps(result,sort_keys=True),flush=True)
            print("FCDE_NATIVE_PASS",flush=True)
        except Exception:
            if logpath.exists(): print(logpath.read_text(errors="replace")[-8000:],flush=True)
            raise
if __name__=="__main__":main()
