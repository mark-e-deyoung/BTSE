"""R20 generated-only BCE/BTSE reference contract. Not production auth or deployment."""
import base64, hashlib, json, os, sys, tempfile, threading, time, unittest
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.request import Request, urlopen
from urllib.error import HTTPError

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"selective"))
from test_selective import P,SIZES,fixture,pieces_for,VerifiedStore

SAMPLE=b"day,value\n1,10\n2,20\n3,15\n"
NAMES=("prefix.bin","target.csv","suffix.bin")
TOKEN_A="fixture-authority-a"
TOKEN_B="fixture-authority-b"
def sha(data): return hashlib.sha256(data).hexdigest()
def emit(kind,**kw): print("R20_"+kind+" "+json.dumps(kw,sort_keys=True),flush=True)
def inputs():
    parts=fixture()
    parts[1]=SAMPLE+parts[1][len(SAMPLE):]
    return parts
def bencode(v):
    if isinstance(v,int):return b"i"+str(v).encode()+b"e"
    if isinstance(v,bytes):return str(len(v)).encode()+b":"+v
    if isinstance(v,list):return b"l"+b"".join(bencode(x) for x in v)+b"e"
    if isinstance(v,dict):return b"d"+b"".join(bencode(k)+bencode(v[k]) for k in sorted(v))+b"e"
    raise TypeError(type(v))
def meta(parts):
    raw=b"".join(parts)
    return {b"name":b"generated",b"piece length":P,
            b"pieces":b"".join(hashlib.sha1(raw[i:i+P]).digest() for i in range(0,len(raw),P)),
            b"files":[{b"length":len(data),b"path":[name.encode()]} for name,data in zip(NAMES,parts)]}
def manifest(info):
    return {"target":hashlib.sha1(info).hexdigest(),"manifest_sha256":sha(info),
            "source":"btse","verification":"INFOHASH_VERIFIED","files_complete":True,
            "files":[{"index":i,"path":"generated/"+n,"size":SIZES[i]} for i,n in enumerate(NAMES)]}
def sample_request(m,**overrides):
    return dict({"request_id":"r1","target":m["target"],"manifest_sha256":m["manifest_sha256"],
        "file_index":1,"offset":0,"length":len(SAMPLE),"max_piece_bytes":P,"epoch":1},**overrides)
class Deny(Exception):
    def __init__(self,status,reason): self.status=status;self.reason=reason
class Service:
    def __init__(self,m,fetch):
        self.m=m;self.fetch=fetch;self.epoch=1;self.samples={};self.keys={};self.lock=threading.Lock()
        self.calls=0
    def scope(self,token):
        if token==TOKEN_A:return "a"
        if token==TOKEN_B:return "b"
        raise Deny(401,"UNAUTHENTICATED")
    def acquire(self,token,q):
        scope=self.scope(token)
        if set(q)!=set(sample_request(self.m)):raise Deny(400,"INVALID_FIELDS")
        if any(type(q[k]) is not int for k in ("file_index","offset","length","max_piece_bytes","epoch")):
            raise Deny(400,"INVALID_RANGE")
        if q["target"]!=self.m["target"] or q["manifest_sha256"]!=self.m["manifest_sha256"]:
            raise Deny(409,"MANIFEST_MISMATCH")
        if q["epoch"]!=self.epoch:raise Deny(403,"STALE_EPOCH")
        if scope!="a" or q["file_index"]!=1:raise Deny(403,"SCOPE_DENIED")
        if not isinstance(q["request_id"],str) or not 1<=len(q["request_id"])<=64 or not 0<q["length"]<=4096:
            raise Deny(400,"INVALID_REQUEST")
        try:
            selected,cost=pieces_for([(q["file_index"],q["offset"],q["length"])],SIZES,cap=q["max_piece_bytes"])
        except ValueError:raise Deny(422,"RANGE_OR_BUDGET")
        key=(scope,q["request_id"]);fp=sha(json.dumps(q,sort_keys=True).encode())
        with self.lock:
            if key in self.keys:
                old,sid=self.keys[key]
                if old!=fp:raise Deny(409,"IDEMPOTENCY_CONFLICT")
                return self.samples[sid][2]
            self.calls+=1
            data=self.fetch(selected,q["file_index"],q["offset"],q["length"])
            if len(data)!=q["length"]:raise Deny(502,"INCOMPLETE")
            sid=sha((scope+fp).encode())
            receipt={"sample_id":sid,"target":q["target"],"manifest_sha256":q["manifest_sha256"],
                "file_index":q["file_index"],"offset":q["offset"],"length":q["length"],
                "sha256":sha(data),"piece_bytes":cost,"epoch":self.epoch,
                "verification":"VERIFIED_RANGE","complete_torrent":False,
                "semantic_scope":"INSPECTED_RANGE_ONLY"}
            self.samples[sid]=(scope,data,receipt);self.keys[key]=(fp,sid)
            return receipt
    def content(self,token,sid):
        scope=self.scope(token)
        with self.lock:
            if sid not in self.samples or self.samples[sid][0]!=scope:raise Deny(404,"NOT_FOUND")
            _,data,r=self.samples[sid]
            if r["epoch"]!=self.epoch:raise Deny(403,"STALE_EPOCH")
            return data
def make_mock():
    parts=inputs();raw=b"".join(parts);m=manifest(bencode(meta(parts)))
    hashes=[hashlib.sha1(raw[i:i+P]).digest() for i in range(0,len(raw),P)]
    def fetch(selected,f,off,n):
        store=VerifiedStore(len(raw),hashes,selected)
        for i in selected:store.admit(i,raw[i*P:(i+1)*P])
        return store.read(sum(SIZES[:f])+off,n)
    return Service(m,fetch)
def handler(service):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self,*args):pass
        def respond(self,status,obj,ctype="application/json"):
            data=json.dumps(obj,ensure_ascii=False).encode() if ctype=="application/json" else obj
            self.send_response(status);self.send_header("Content-Type",ctype)
            self.send_header("Content-Length",str(len(data)));self.send_header("Cache-Control","no-store")
            self.send_header("X-Content-Type-Options","nosniff");self.end_headers();self.wfile.write(data)
        def do_GET(self):
            try:
                token=self.headers.get("Authorization","").removeprefix("Bearer ")
                service.scope(token)
                if self.path=="/manifest": self.respond(200,service.m)
                elif self.path.startswith("/samples/") and self.path.endswith("/content"):
                    self.respond(200,service.content(token,self.path.split("/")[2]),"application/octet-stream")
                else:raise Deny(404,"NOT_FOUND")
            except Deny as e:self.respond(e.status,{"error":e.reason})
        def do_POST(self):
            try:
                if self.path!="/samples":raise Deny(404,"NOT_FOUND")
                n=int(self.headers.get("Content-Length","0"))
                if not 0<n<=8192:raise Deny(400,"BODY_LIMIT")
                q=json.loads(self.rfile.read(n))
                if not isinstance(q,dict):raise Deny(400,"INVALID_BODY")
                self.respond(200,service.acquire(self.headers.get("Authorization","").removeprefix("Bearer "),q))
            except Deny as e:self.respond(e.status,{"error":e.reason})
            except (ValueError,TypeError):self.respond(400,{"error":"INVALID_BODY"})
    return Handler
@contextmanager
def serve(cls,port=0):
    s=ThreadingHTTPServer(("127.0.0.1",port),cls)
    t=threading.Thread(target=s.serve_forever,daemon=True);t.start()
    try:yield "http://127.0.0.1:"+str(s.server_port)
    finally:s.shutdown();s.server_close();t.join()
def req(url,path,token=TOKEN_A,body=None):
    h={"Authorization":"Bearer "+token}
    data=None
    if body is not None:h["Content-Type"]="application/json";data=json.dumps(body).encode()
    try:
        with urlopen(Request(url+path,data=data,headers=h),timeout=35) as r:
            b=r.read()
            return r.status,json.loads(b) if r.headers.get_content_type()=="application/json" else b
    except HTTPError as e:return e.code,json.loads(e.read())
def exercise(t,s,full=True):
    with serve(handler(s)) as url:
        code,m=req(url,"/manifest");t.assertEqual(code,200)
        t.assertEqual(s.calls,0)
        q=sample_request(m)
        for bad,code in [(dict(q,manifest_sha256="bad"),409),(dict(q,max_piece_bytes=P-1),422),
                         (dict(q,file_index=0),403),(dict(q,offset=40959,length=2),422),
                         (dict(q,epoch=0),403)]:
            t.assertEqual(req(url,"/samples",body=bad)[0],code)
        t.assertEqual(req(url,"/samples",token=TOKEN_B,body=q)[0],403)
        t.assertEqual(s.calls,0)
        code,r=req(url,"/samples",body=q);t.assertEqual(code,200)
        t.assertEqual(r["sha256"],sha(SAMPLE));t.assertEqual(r["piece_bytes"],P)
        path="/samples/"+r["sample_id"]+"/content"
        t.assertEqual(req(url,path),(200,SAMPLE))
        t.assertEqual(req(url,path,token=TOKEN_B)[0],404)
        t.assertEqual(req(url,path,token="none")[0],401)
        t.assertEqual(req(url,"/samples",body=q),(200,r));t.assertEqual(s.calls,1)
        t.assertEqual(req(url,"/samples",body=dict(q,length=2))[0],409)
        t.assertFalse(r["complete_torrent"]);t.assertEqual(r["semantic_scope"],"INSPECTED_RANGE_ONLY")
        s.epoch=2;t.assertEqual(req(url,path)[0],403)
        t.assertEqual(req(url,"/samples",body=q)[0],403)
        emit("CONTRACT",requested=r["length"],piece_bytes=r["piece_bytes"],fetches=s.calls,
             cross_scope_denied=True,budget_denied=True,stale_manifest_denied=True,revoked_denied=True,
             replay_same=True,complete=False,digest=r["sha256"])
class Contract(unittest.TestCase):
    def test_scoped_reference(self):exercise(self,make_mock())

class Native(unittest.TestCase):
    def test_magnet_then_bce_request(self):
        import libtorrent as lt
        parts=inputs();raw=b"".join(parts);info=bencode(meta(parts));m=manifest(info)
        ti=lt.torrent_info(bencode({b"info":meta(parts)}))
        def session():
            return lt.session({"listen_interfaces":"127.0.0.1:0","outgoing_interfaces":"127.0.0.1",
                "enable_dht":False,"enable_lsd":False,"enable_upnp":False,"enable_natpmp":False,
                "enable_incoming_utp":False,"enable_outgoing_utp":False})
        def wait(predicate,msg,seconds=25):
            end=time.monotonic()+seconds
            while time.monotonic()<end:
                if predicate():return
                time.sleep(.05)
            self.fail(msg)
        def params(path):
            p=lt.add_torrent_params();p.save_path=str(path)
            p.flags &= ~lt.torrent_flags.auto_managed
            p.flags &= ~lt.torrent_flags.paused
            return p
        with tempfile.TemporaryDirectory() as d:
            base=Path(d);sp=base/"seed";(sp/"generated").mkdir(parents=True)
            for name,data in zip(NAMES,parts):(sp/"generated"/name).write_bytes(data)
            seed=session();p=params(sp);p.ti=ti;p.flags|=lt.torrent_flags.seed_mode
            sh=seed.add_torrent(p);wait(lambda:sh.status().is_seeding and seed.listen_port()>0,"seed ready")
            peer=("127.0.0.1",seed.listen_port())
            ms=session();p=lt.parse_magnet_uri("magnet:?xt=urn:btih:"+m["target"])
            p.save_path=str(base/"metadata");p.flags &= ~lt.torrent_flags.auto_managed;p.flags &= ~lt.torrent_flags.paused
            p.flags |= lt.torrent_flags.upload_mode
            if hasattr(lt.torrent_flags,"default_dont_download"):p.flags |= lt.torrent_flags.default_dont_download
            mh=ms.add_torrent(p);self.assertFalse(mh.status().has_metadata)
            mh.connect_peer(peer);wait(lambda:mh.status().has_metadata,"BEP9 metadata")
            remote=mh.torrent_file();actual=bytes(remote.metadata())
            self.assertEqual(actual,info);self.assertEqual(hashlib.sha1(actual).hexdigest(),m["target"])
            observed=[{"index":i,"path":remote.files().file_path(i),"size":remote.files().file_size(i)}
                      for i in range(remote.num_files())]
            self.assertEqual(observed,m["files"])
            time.sleep(.3);self.assertEqual(mh.status().total_payload_download,0)
            self.assertFalse(any(mh.have_piece(i) for i in range(remote.num_pieces())))
            emit("METADATA",engine=lt.version,files=len(observed),info_bytes=len(actual),payload_bytes=0,
                 from_hash_only=True,manifest_sha256=sha(actual))
            ms.remove_torrent(mh)
            def fetch(selected,f,off,n):
                s=session();p=params(base/"selected");p.ti=remote
                p.piece_priorities=[7 if i in selected else 0 for i in range(remote.num_pieces())]
                h=s.add_torrent(p)
                wait(lambda:list(h.get_piece_priorities())==[7 if i in selected else 0 for i in range(9)],"priorities")
                h.connect_peer(peer);wait(lambda:all(h.have_piece(i) for i in selected),"selected transfer")
                time.sleep(.3)
                have={i for i in range(9) if h.have_piece(i)}
                self.assertEqual(have,selected);self.assertFalse(h.status().is_seeding)
                verified={}
                for i in selected:h.read_piece(i)
                def read_alerts():
                    for a in s.pop_alerts():
                        if isinstance(a,lt.read_piece_alert):
                            self.assertEqual(a.error.value(),0);verified[int(a.piece)]=bytes(a.buffer)
                    return len(verified)==len(selected)
                wait(read_alerts,"read_piece")
                store=VerifiedStore(len(raw),[hashlib.sha1(raw[i:i+P]).digest() for i in range(0,len(raw),P)],selected)
                for i,data in verified.items():self.assertEqual(data,raw[i*P:(i+1)*P]);store.admit(i,data)
                payload=h.status().total_payload_download
                self.assertEqual(payload,P)
                out=store.read(sum(SIZES[:f])+off,n);self.assertEqual(out,SAMPLE)
                emit("TRANSFER",payload_bytes=payload,verified_pieces=sorted(have),requested=len(out),
                     total=len(raw),complete=False)
                s.remove_torrent(h);return out
            exercise(self,Service(m,fetch))
            seed.remove_torrent(sh)

def browser_handler(btse):
    """Fixture BCE broker: engine token stays server-side; no live auth integration."""
    page=(Path(__file__).parent/"preview.html").read_bytes()
    class Browser(BaseHTTPRequestHandler):
        def log_message(self,*args):pass
        def respond(self,code,body,ctype="application/json"):
            data=json.dumps(body,ensure_ascii=False).encode() if ctype=="application/json" else body
            self.send_response(code);self.send_header("Content-Type",ctype)
            self.send_header("Content-Length",str(len(data)));self.send_header("Cache-Control","no-store")
            self.send_header("X-Content-Type-Options","nosniff")
            self.send_header("Content-Security-Policy","default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; object-src 'none'; base-uri 'none'")
            self.end_headers();self.wfile.write(data)
        def do_GET(self):
            if self.path=="/":self.respond(200,page,"text/html; charset=utf-8");return
            if self.path=="/cached":
                # Intentionally incomplete surveillance fixture. NOT real Bitmagnet.
                m=make_mock().m;self.respond(200,{"target":m["target"],"source":"bitmagnet","state":"CAPPED",
                    "files":[m["files"][0]],"has_more":True});return
            if self.path=="/live":
                code,m=req(btse,"/manifest");self.respond(code,m);return
            if self.path.startswith("/view/"):
                code,b=req(btse,"/samples/"+self.path.split("/")[-1]+"/content")
                if code!=200:self.respond(code,b);return
                self.respond(200,{"text":b.decode("utf-8"),"sha256":sha(b),"length":len(b)});return
            self.respond(404,{"error":"NOT_FOUND"})
        def do_POST(self):
            if self.path!="/sample":self.respond(404,{"error":"NOT_FOUND"});return
            n=int(self.headers.get("Content-Length","0"))
            if not 0<n<=8192:self.respond(400,{"error":"BODY_LIMIT"});return
            code,r=req(btse,"/samples",body=json.loads(self.rfile.read(n)));self.respond(code,r)
    return Browser

if __name__=="__main__":
    if len(sys.argv)>1 and sys.argv[1]=="serve":
        with serve(handler(make_mock())) as url:
            with serve(browser_handler(url),port=8765):
                print("READY",flush=True);threading.Event().wait()
    else:unittest.main()
