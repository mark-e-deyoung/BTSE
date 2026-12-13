#!/usr/bin/env python3
"""R70 bounded read-only multi-task Unix API over existing R26 and Foundry.

HOSTED GENERATED-ONLY qualification, not an acquisition service, scheduler,
HLIB credential provider, native TrueNAS admission, or authenticated production
control plane. Work/task state is owned by Go R26 and Foundry #352, not this API.
"""
from __future__ import annotations

from collections import deque
import argparse
import hmac
from http.server import BaseHTTPRequestHandler
import json
import os
from pathlib import Path
import re
import signal
import socket
import socketserver
import stat
import sys
import threading
import time

from rdte.r68.status import snapshot, Refused as SnapshotRefused
from rdte.r67.functional_trace import upstream

SCHEMA="btse-r70-hosted-multitask-unix/v1"
TASKS_SCHEMA="btse-r70-hosted-task-registry/v1"
ID=re.compile(r"^[a-z][a-z0-9_-]{0,47}$")
MAX_CONFIG=16384
MAX_CLIENTS=8
CLIENT_IDLE_SECONDS=2.0
REQUEST_TRANSPORT_SECONDS=4.0  # absolute socket budget, not operation cancellation
STATES={"RUNNING_LOCAL_CONTROL_ONLY","STOPPED"}
PHASES={"startup","request","shutdown","heartbeat"}


class Refused(ValueError):
    pass


def require(ok,code):
    if not ok: raise Refused(code)


def owned(path: Path,root: Path,*,exists=True):
    path=Path(path)
    require(path.is_absolute() and path.is_relative_to(root) and path !=root
            and '..' not in path.parts,
            "NON_OWNED_PATH")
    # Nothing beneath the owned root is allowed to redirect outside it.
    for p in (path,*path.parents):
        if p==root: break
        if p.exists() or p.is_symlink():
            require(not p.is_symlink(),"SYMLINK_PATH_REFUSED")
    if exists: require(path.exists(),"MISSING_OWNED_PATH")
    return path


def private_root(root:Path):
    root=Path(root)
    require(root.is_absolute() and root.is_dir() and not root.is_symlink(),
            "PRIVATE_ROOT_REFUSED")
    real=root.resolve(strict=True)
    require(real==root and root.stat().st_uid==os.geteuid() and
            root.stat().st_mode & 0o077==0,"PRIVATE_ROOT_OWNERSHIP_REFUSED")
    return root


def read_config(path:Path,root:Path):
    path=owned(path,root)
    require(path.is_file() and not path.is_symlink() and
            0<path.stat().st_size<=MAX_CONFIG,"CONFIG_SIZE_REFUSED")
    try:
        # Duplicate fields and non-finite numbers are forbidden.
        def pairs(items):
            result={}
            for k,v in items:
                require(k not in result,"DUPLICATE_CONFIG_KEY")
                result[k]=v
            return result
        data=json.loads(path.read_bytes(),object_pairs_hook=pairs,
                        parse_constant=lambda _:(_ for _ in ()).throw(Refused("NONFINITE_CONFIG")))
    except (ValueError,UnicodeError,RecursionError) as err:
        if isinstance(err,Refused):raise
        raise Refused("CONFIG_JSON_REFUSED") from err
    require(type(data) is dict and set(data)=={"schema","tasks"} and
            data["schema"]==TASKS_SCHEMA and type(data["tasks"]) is list and
            1<=len(data["tasks"])<=8,"CONFIG_SHAPE_REFUSED")
    tasks={}
    keys={"id","work","attempt_label","request","epoch","state","manifest",
          "stage","journal","anchor"}
    for record in data["tasks"]:
        require(type(record) is dict and set(record)==keys,"TASK_SHAPE_REFUSED")
        for field in ("id","work","attempt_label","request"):
            require(type(record[field]) is str and ID.fullmatch(record[field]),
                    "TASK_ID_REFUSED")
        require(record["id"] not in tasks and type(record["epoch"]) is int and
                1<=record["epoch"]<=100,"DUPLICATE_OR_INVALID_TASK")
        normalized=dict(record)
        for field in ("state","manifest","stage","journal","anchor"):
            require(type(record[field]) is str,"TASK_PATH_REFUSED")
            normalized[field]=owned(Path(record[field]),root,exists=field!="stage")
        tasks[record["id"]]=normalized
    return tasks


class Diagnostics:
    def __init__(self,emit=None,verbosity="info",heartbeat_ms=1000):
        require(verbosity in ("error","info","debug") and
                type(heartbeat_ms) is int and 100<=heartbeat_ms<=300000,
                "OBSERVABILITY_CONFIG_REFUSED")
        self.emit=emit or (lambda _: None)
        self.verbosity=verbosity
        self.heartbeat_ms=heartbeat_ms
        self.lock=threading.Lock()
        self.seq=0
        self.events=deque(maxlen=1024) # bounded host-local diagnostic memory; NOT native custody
        self.started=time.monotonic_ns()

    def event(self,code,phase,level="info"):
        require(phase in PHASES and re.fullmatch(r"[A-Z_]{1,60}",code) and
                level in ("error","info","debug"),"DIAGNOSTIC_CODE_REFUSED")
        priority={"debug":0,"info":1,"error":2}
        if phase not in {"startup","shutdown","heartbeat"} and priority[level]<priority[self.verbosity]:return
        with self.lock:
            self.seq+=1
            doc={"schema":"btse-r70-hosted-diagnostic/v1",
                 "classification":"LOCAL_SERVICE_OBSERVER_ONLY",
                 "sequence":self.seq,"code":code,"phase":phase,"level":level,
                 "elapsed_ms":(time.monotonic_ns()-self.started)//1_000_000,
                 "worker_liveness":"UNKNOWN","native_authority":False}
            self.events.append(doc)
            self.emit(json.dumps(doc,sort_keys=True,separators=(",",":")))


class UnixServer(socketserver.ThreadingMixIn,socketserver.UnixStreamServer):
    daemon_threads=True
    allow_reuse_address=False
    def __init__(self,sockpath:Path,registry,control:Path,foundry:Path,token:str,
                 diagnostic:Diagnostics):
        require(sockpath.is_absolute() and not sockpath.exists() and
                not sockpath.is_symlink(),"SOCKET_ALREADY_PRESENT")
        self.registry=registry
        self.control=control
        self.foundry=foundry
        self.token=token
        self.diagnostic=diagnostic
        self.read_lock=threading.RLock()
        self.client_slots=threading.BoundedSemaphore(MAX_CLIENTS)
        self._stop=threading.Event()
        self._pulse=None
        super().__init__(str(sockpath),Handler)
        try:
            os.chmod(sockpath,0o600)
            st=os.lstat(sockpath)
            require(stat.S_ISSOCK(st.st_mode) and st.st_uid==os.geteuid()
                    and st.st_mode & 0o077==0,"SOCKET_PERMISSION_REFUSED")
            self.socket_inode=(st.st_dev,st.st_ino)
            self.sockpath=sockpath
        except BaseException:
            super().server_close()
            raise

    def begin(self):
        require(self._pulse is None,"DUPLICATE_HEARTBEAT_THREAD")
        self.diagnostic.event("OBSERVER_START","startup")
        self._pulse=threading.Thread(target=self._heartbeat,name="btse-r70-observer",daemon=True)
        self._pulse.start()

    def _heartbeat(self):
        while not self._stop.wait(self.diagnostic.heartbeat_ms/1000):
            self.diagnostic.event("SERVER_OBSERVER_ALIVE","heartbeat",level="info")

    def snapshot(self,key):
        row=self.registry[key]
        with self.read_lock:
            # Recheck configured custody before each read; same-UID TOCTOU
            # remains outside this hosted fixture trust boundary.
            root=private_root(self.sockpath.parent)
            for field in ("state","manifest","stage","journal","anchor"):
                owned(row[field],root,exists=field!="stage")
            return snapshot(self.control,row["state"],row["manifest"],row["stage"],
                row["journal"],row["anchor"],self.foundry,row["work"],
                row["attempt_label"],row["request"],row["epoch"])

    def process_request(self,request,client_address):
        if not self.client_slots.acquire(blocking=False):
            request.close()
            self.diagnostic.event("MAX_CLIENTS_REFUSED","request",level="error")
            return
        try:
            super().process_request(request,client_address)
        except BaseException:
            self.client_slots.release()
            raise

    def process_request_thread(self,request,client_address):
        expired=threading.Event()
        def expire():
            expired.set()
            try:request.shutdown(socket.SHUT_RDWR)
            except OSError:pass # exact accepted socket, possibly already closed
        timer=threading.Timer(REQUEST_TRANSPORT_SECONDS,expire)
        timer.daemon=True
        try:
            timer.start()
            super().process_request_thread(request,client_address)
        finally:
            timer.cancel()
            if timer.ident is not None:timer.join()
            self.client_slots.release()
            if expired.is_set():
                self.diagnostic.event("REQUEST_TRANSPORT_DEADLINE","request",level="error")

    def handle_error(self,request,client_address):
        # Do not log request content, raw exception or path on socket loss.
        exc=sys.exc_info()[1]
        code=("REQUEST_TRANSPORT_CLOSED" if isinstance(exc,(BrokenPipeError,ConnectionResetError,TimeoutError))
              else "REQUEST_HANDLER_FAILED")
        self.diagnostic.event(code,"request",level="error")

    def close_owned(self):
        self._stop.set()
        if self._pulse:
            self._pulse.join(timeout=3)
        # Graceful stop first; only exact inode may be unlinked.
        self.shutdown()
        self.server_close()
        try:
            st=os.lstat(self.sockpath)
        except FileNotFoundError:
            st=None
        if st and (st.st_dev,st.st_ino)==self.socket_inode:
            self.sockpath.unlink()
        self.diagnostic.event("OBSERVER_STOP","shutdown")


class Handler(BaseHTTPRequestHandler):
    protocol_version="HTTP/1.0"
    server_version="BTSE-R70-Hosted"
    sys_version=""
    def log_message(self,*args):pass

    def reply(self,status,doc):
        raw=json.dumps(doc,sort_keys=True,separators=(",",":")).encode()
        require(len(raw)<=32768,"RESPONSE_BUDGET")
        self.send_response(status)
        self.send_header("Content-Type","application/json")
        self.send_header("Content-Length",str(len(raw)))
        self.send_header("Cache-Control","no-store")
        self.send_header("X-BTSE-Scope","HOSTED_GENERATED_ONLY_NOT_NATIVE")
        self.end_headers()
        self.wfile.write(raw)

    def setup(self):
        self.request.settimeout(CLIENT_IDLE_SECONDS)
        super().setup()

    def do_GET(self):
        s=self.server
        # Reject uploads and request smuggling; GET carries no body.
        lengths=self.headers.get_all("Content-Length",[])
        if self.headers.get_all("Transfer-Encoding",[]) or lengths not in ([],["0"]):
            s.diagnostic.event("INVALID_REQUEST","request",level="error")
            return self.reply(400,{"error":"INVALID_REQUEST"})
        auth=self.headers.get_all("Authorization",[])
        if (len(auth)!=1 or not auth[0].isascii() or
                not hmac.compare_digest(auth[0],"Bearer "+s.token)):
            s.diagnostic.event("UNAUTHORIZED","request",level="error")
            return self.reply(401,{"error":"UNAUTHORIZED"})
        if self.path=="/healthz":
            return self.reply(200,{
                "schema":SCHEMA,"status":"RUNNING_LOCAL_CONTROL_ONLY",
                "observer_liveness":"LOCAL_SERVICE_ONLY","worker_liveness":"UNKNOWN",
                "native_admission":False,"production_ready":False,
                "task_count":len(s.registry)})
        if self.path=="/v1/tasks":
            s.diagnostic.event("READ_INVENTORY","request",level="debug")
            return self.reply(200,{
                "schema":SCHEMA,"classification":"INVENTORY_ONLY_NOT_STATE",
                "task_ids":sorted(s.registry),
                "native_admission":False,"production_ready":False})
        match=re.fullmatch(r"/v1/tasks/([a-z][a-z0-9_-]{0,47})/status",self.path)
        if not match or match.group(1) not in s.registry:
            s.diagnostic.event("UNKNOWN_ROUTE","request",level="info")
            return self.reply(404,{"error":"NOT_FOUND"})
        try:
            doc=s.snapshot(match.group(1))
        except (SnapshotRefused,Refused,OSError,ValueError,RuntimeError) as err:
            s.diagnostic.event("STATUS_RECONCILIATION_REQUIRED","request",level="error")
            return self.reply(409,{"error":"STATUS_RECONCILIATION_REQUIRED"})
        s.diagnostic.event("READ_STATUS","request",level="info")
        return self.reply(200,doc)

    def do_POST(self):self.reply(405,{"error":"READ_ONLY"})
    def do_PUT(self):self.reply(405,{"error":"READ_ONLY"})
    def do_PATCH(self):self.reply(405,{"error":"READ_ONLY"})
    def do_DELETE(self):self.reply(405,{"error":"READ_ONLY"})


def create_server(root:Path,registry_path:Path,foundry:Path,control:Path,
                  token:str,diagnostic:Diagnostics):
    require(os.getenv("BTSE_R70_GENERATED_ONLY")=="1" and
            os.getenv("BTSE_R66_GENERATED_ONLY")=="1" and
            os.getenv("BTSE_R68_STATUS_VIEW")=="1","SYNTHETIC_GUARD_REFUSED")
    root=private_root(root)
    require(type(token) is str and 24<=len(token)<=256 and
            all(33<=ord(ch)<=126 for ch in token),
            "LOCAL_TOKEN_REFUSED")
    require(control.is_absolute() and control.is_file() and
            not control.is_symlink() and control.name=="btse-r66-control",
            "CONTROL_BINARY_REFUSED")
    # Original Foundry code must remain source pinned before the first request.
    upstream(foundry)
    tasks=read_config(registry_path,root)
    service=UnixServer(root/"btse-r70.sock",tasks,control,foundry,token,diagnostic)
    service.begin()
    return service


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--root",type=Path,required=True)
    p.add_argument("--registry",type=Path,required=True)
    p.add_argument("--foundry",type=Path,required=True)
    p.add_argument("--control",type=Path,required=True)
    p.add_argument("--heartbeat-ms",type=int,default=1000)
    p.add_argument("--verbosity",choices=("error","info","debug"),default="info")
    a=p.parse_args(argv)
    service=None
    try:
        token=os.getenv("BTSE_R70_LOCAL_TOKEN","")
        diagnostics=Diagnostics(emit=lambda x: print(x,flush=True),
                                heartbeat_ms=a.heartbeat_ms,
                                verbosity=a.verbosity)
        service=create_server(a.root,a.registry,a.foundry,a.control,token,diagnostics)
        def stop(_signal,_frame):
            # Trigger shutdown from a separate thread because HTTP server
            # shutdown must not run in the current serve_forever thread.
            threading.Thread(target=service.shutdown,daemon=True).start()
        signal.signal(signal.SIGTERM,stop)
        signal.signal(signal.SIGINT,stop)
        service.serve_forever(poll_interval=0.1)
        return 0
    except (Refused,OSError,ValueError,RuntimeError) as exc:
        print("R70_SERVICE_NOT_AUTHORIZED_OR_RECONCILIATION_REQUIRED",file=sys.stderr)
        return 2
    finally:
        if service:
            service.close_owned()


if __name__=="__main__":
    raise SystemExit(main())
