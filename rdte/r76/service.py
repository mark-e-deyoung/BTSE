"""R76 hosted-only, long-lived admission/dispatch owner.

R26 owns task states; R75 owns inherited lease/enrollment; R72 owns worker
execution and original Foundry events. No provider URLs, production grants,
automatic UNKNOWN retry, remote listener or second persistent task store.
"""
from concurrent.futures import ThreadPoolExecutor
import argparse
import hmac
import os
from pathlib import Path
import re
import signal
import threading
import time
from rdte.r67.functional_trace import require, upstream, Refused
from rdte.r70.service import UnixServer, Handler, Diagnostics, Refused as HTTPRefused
from rdte.r72.batch import run_task
from rdte.r72.common import DYNAMIC_ID, gate, policy
from rdte.r75.custody import owner_lease, validate_enrollment, validate_lease, write_json, load_json, dispatch_evidence
from rdte.r75.service import admit, go, status

MAX_TASKS = 8
MAX_PARALLEL = 2
SCHEMA = "btse-r76-generated-service/v1"

def dynamic_id(task):
    require(type(task) is str and DYNAMIC_ID.fullmatch(task), "TASK_ID_REFUSED")
    return task

class Owner:
    def __init__(self,root,foundry,control,source,fd,heartbeat=1):
        gate(root,source)
        require(os.getenv("BTSE_R76_GENERATED_ONLY")=="1","R76_GUARD_REFUSED")
        validate_lease(root,fd)
        policy(heartbeat)
        upstream(foundry)
        require(control.is_absolute() and control.is_file() and not control.is_symlink()
                and control.name=="btse-r66-control","CONTROL_REFUSED")
        self.root,self.foundry,self.control,self.source,self.fd=root,foundry,control,source,fd
        self.heartbeat=heartbeat
        self.mu=threading.RLock()
        self.stopping=threading.Event()
        self.active={}
        self.cancel_events={}
        self.refusals=set() # transient suppression only; durable evidence remains R26 + Foundry
        self.max_observed=0
        self.pool=ThreadPoolExecutor(max_workers=MAX_PARALLEL)
        self.thread=None
        self.rolling=os.getenv("BTSE_R88_ROLLING")=="1"
        self.inventory_limit=MAX_TASKS
        if self.rolling:
            profile=os.getenv("BTSE_ROLLING_LIMIT","24")
            require(profile in ("24","40","64"),"ROLLING_LIMIT_REFUSED")
            self.inventory_limit=int(profile)
        self.retained=set()
        if self.rolling:
            names=self.inventory()
            self.free_verified(names,MAX_TASKS)
            require(len(names)-len(self.retained)<=MAX_TASKS,"INVENTORY_BUDGET")

    def free_verified(self,names,target):
        # Derived scheduling index only. R26 and anchored history stay in place.
        for task in names:
            if len(names)-len(self.retained)<=target:
                break
            if task in self.active or task in self.retained or task in self.refusals:
                continue
            validate_enrollment(self.root,task,self.source)
            if go(self.root,task,self.control,"status")["state"]!="VERIFIED":
                continue
            row=status(self.root,task,self.foundry,self.control,self.source)
            require(row["state"]=="VERIFIED" and row["history"]=="HISTORICAL_ONLY"
                    and row["attempt"]==1 and row["verified_bytes"]>0,
                    "ENROLLMENT_RECONCILIATION_REQUIRED")
            if os.getenv("BTSE_R90_RECLAIM_FIXTURE")=="1":
                from rdte.r90.retention import reclaim
                reclaim(self.root, self.fd, self.source, task, row)
            self.retained.add(task)

    def inventory(self):
        names=sorted(p.name for p in self.root.iterdir() if DYNAMIC_ID.fullmatch(p.name))
        require(len(names)<=self.inventory_limit,"INVENTORY_BUDGET")
        require(self.retained.issubset(names),"ENROLLMENT_RECONCILIATION_REQUIRED")
        return names

    def admission(self,task):
        dynamic_id(task)
        with self.mu:
            require(not self.stopping.is_set(),"SERVICE_STOPPING")
            names=self.inventory()
            if task not in names:
                # Reserve one complete generated stage per enrollment, even
                # when queued, cancelled, unresolved or historical. Recompute
                # under the owner mutex after restart. Never credit cleanup.
                limit=os.getenv("BTSE_FIXTURE_STAGE_BYTES")
                if limit is not None:
                    from rdte.r65.test_full_transfer import fixture_files
                    size=sum(len(data) for _,data in fixture_files())
                    require(re.fullmatch(r"[1-9][0-9]{0,14}",limit) is not None
                            and (len(names)+1)*size<=int(limit),"STAGE_BUDGET")
                if self.rolling:
                    require(len(names)<self.inventory_limit,"INVENTORY_BUDGET")
                    self.free_verified(names,MAX_TASKS-1)
                require(len(names)-len(self.retained)<MAX_TASKS,"INVENTORY_BUDGET")
            # Global OFD lease is already held by this exact controller and
            # inherited by its children; admissions do not wait for a wave.
            return admit(self.root,task,self.control,self.source,lease_fd=self.fd)

    def task_status(self,task):
        dynamic_id(task)
        with self.mu:
            require(task in self.inventory(),"TASK_NOT_ENROLLED")
            return status(self.root,task,self.foundry,self.control,self.source)

    def cancel_intent(self,task):
        path=self.root/task/"cancel-request.json"
        expected={"schema":"btse-r79-cancel-intent/v1","task":task,"source":self.source}
        if path.exists() or path.is_symlink():
            require(load_json(path)==expected,"CANCEL_INTENT_DRIFT")
            return False
        write_json(path,expected)
        return True

    def request_cancel(self,task):
        dynamic_id(task)
        with self.mu:
            require(not self.stopping.is_set(),"SERVICE_STOPPING")
            require(task in self.inventory(),"TASK_NOT_ENROLLED")
            validate_enrollment(self.root,task,self.source)
            row=go(self.root,task,self.control,"status")
            state=row["state"]
            if state=="CANCELLED":
                # Status is durable but a prior crash can leave history unanchored.
                return {"task":task,"state":state,"idempotent":True,"request_accepted":True,
                        "native_admission":False,"retry_authorized":False}
            require(state in ("QUEUED","RUNNING"),"TASK_NOT_CANCELLABLE")
            if task in self.active:
                require(state=="RUNNING","DISPATCH_TRANSITION_BUSY")
                event=self.cancel_events[task]
                created=self.cancel_intent(task)
                event.set()
                return {"task":task,"state":state,"idempotent":not created,
                        "request_accepted":True,"native_admission":False,"retry_authorized":False}
            require(state=="QUEUED","EXPLICIT_RECOVERY_REQUIRED")
            own=self.root/task
            require(not dispatch_evidence(own),
                    "EXPLICIT_RECOVERY_REQUIRED")
            created=self.cancel_intent(task)
            require(go(self.root,task,self.control,"cancel")["state"]=="CANCELLED","CANCEL_FENCE")
            return {"task":task,"state":"CANCELLED","idempotent":not created,
                    "request_accepted":True,"native_admission":False,"retry_authorized":False}

    def health(self):
        with self.mu:
            return {"schema":SCHEMA,"status":"RUNNING_LOCAL_CONTROL_ONLY",
                    "observer_liveness":"LOCAL_SERVICE_ONLY","worker_liveness":"UNKNOWN",
                    "enrolled":len(self.inventory()),"active":len(self.active),
                    "max_parallel":MAX_PARALLEL,"max_observed":self.max_observed,
                    "max_tasks":MAX_TASKS,"retained":len(self.retained),
                    "inventory_limit":self.inventory_limit,"reconciliation_required":sorted(self.refusals),
                    "native_admission":False,"retry_authorized":False,"production_ready":False}

    def tick(self):
        with self.mu:
            for name,f in list(self.active.items()):
                if f.done():
                    try:f.result()
                    except Exception:self.refusals.add(name)
                    del self.active[name]
                    self.cancel_events.pop(name,None)
            if self.stopping.is_set():return
            for name in self.inventory():
                if len(self.active)>=MAX_PARALLEL:break
                if name in self.retained or name in self.active or name in self.refusals:continue
                try:
                    validate_enrollment(self.root,name,self.source)
                    state=go(self.root,name,self.control,"status")["state"]
                    if state!="QUEUED":
                        if state=="RUNNING":self.refusals.add(name)
                        continue
                    own=self.root/name
                    # A queued record with partial dispatch evidence is
                    # reconciliation-required, not permission to replay.
                    if dispatch_evidence(own):
                        self.refusals.add(name)
                        continue
                    if (own/"cancel-request.json").exists() or (own/"cancel-request.json").is_symlink():
                        # An acknowledged durable cancellation intent before a crash
                        # is resolved without dispatching a fresh child.
                        require(not self.cancel_intent(name),"CANCEL_INTENT_DRIFT")
                        require(go(self.root,name,self.control,"cancel")["state"]=="CANCELLED","CANCEL_FENCE")
                        continue
                    event=threading.Event()
                    self.cancel_events[name]=event
                    self.active[name]=self.pool.submit(run_task,self.root,name,self.foundry,
                        self.control,self.source,self.heartbeat,enrolled=True,lease_fd=self.fd,
                        cancel_event=event,finalize_lock=self.mu)
                    self.max_observed=max(self.max_observed,len(self.active))
                except (Refused,RuntimeError,OSError,ValueError):
                    self.refusals.add(name)

    def run(self):
        while not self.stopping.wait(.1):
            try:self.tick()
            except (Refused,RuntimeError,OSError,ValueError):
                self.stopping.set()
                break

    def start(self):
        require(self.thread is None,"OWNER_ALREADY_STARTED")
        self.thread=threading.Thread(target=self.run,name="btse-r76-dispatch")
        self.thread.start()

    def close(self):
        self.stopping.set()
        if self.thread:self.thread.join()
        # Existing workers have a finite child deadline. Finish owned work;
        # queued work remains durable for a subsequent exact-source owner.
        self.pool.shutdown(wait=True,cancel_futures=False)

class ServiceHandler(Handler):
    def authorized(self):
        lengths=self.headers.get_all("Content-Length",[])
        if self.headers.get_all("Transfer-Encoding",[]) or lengths not in ([],["0"]):
            self.reply(400,{"error":"INVALID_REQUEST"})
            return False
        auth=self.headers.get_all("Authorization",[])
        if len(auth)!=1 or not auth[0].isascii() or not hmac.compare_digest(auth[0],"Bearer "+self.server.token):
            self.reply(401,{"error":"UNAUTHORIZED"})
            return False
        return True

    def do_GET(self):
        if not self.authorized():return
        owner=self.server.owner
        try:
            if self.path=="/healthz":
                return self.reply(200,owner.health())
            m=re.fullmatch(r"/v1/tasks/(job-[0-9]{4})/status",self.path)
            if m:return self.reply(200,owner.task_status(m.group(1)))
            return self.reply(404,{"error":"NOT_FOUND"})
        except (Refused,HTTPRefused,RuntimeError,OSError,ValueError):
            return self.reply(409,{"error":"STATUS_RECONCILIATION_REQUIRED"})

    def do_PUT(self):
        if not self.authorized():return
        cancel=re.fullmatch(r"/v1/tasks/(job-[0-9]{4})/cancel",self.path)
        if cancel:
            try:
                result=self.server.owner.request_cancel(cancel.group(1))
                return self.reply(200 if result["state"]=="CANCELLED" else 202,result)
            except (Refused,HTTPRefused,RuntimeError,OSError,ValueError) as e:
                code=str(e)
                if code not in {"TASK_NOT_CANCELLABLE","DISPATCH_TRANSITION_BUSY",
                                "EXPLICIT_RECOVERY_REQUIRED","SERVICE_STOPPING","GO_CONTROL_REFUSED"}:
                    code="CANCEL_RECONCILIATION_REQUIRED"
                return self.reply(409,{"error":code})
        m=re.fullmatch(r"/v1/tasks/(job-[0-9]{4})",self.path)
        if not m:return self.reply(404,{"error":"NOT_FOUND"})
        try:
            result=self.server.owner.admission(m.group(1))
            return self.reply(200 if result["idempotent"] else 201,result)
        except (Refused,HTTPRefused,RuntimeError,OSError,ValueError) as e:
            code=str(e)
            if code not in {"INVENTORY_BUDGET","STAGE_BUDGET","SERVICE_STOPPING","ENROLLMENT_RECONCILIATION_REQUIRED"}:
                code="ADMISSION_RECONCILIATION_REQUIRED"
            return self.reply(409,{"error":code})

from rdte.r81.restart import reclaim, publish

class Service(UnixServer):
    def __init__(self,owner,token,diagnostics):
        self.owner=owner
        require(type(token) is str and 24<=len(token)<=256 and
                all(33<=ord(c)<=126 for c in token),"LOCAL_TOKEN_REFUSED")
        reclaim(owner.root,owner.fd,owner.source)
        super().__init__(owner.root/"btse-r76.sock",{},owner.control,owner.foundry,token,diagnostics)

        try:
            self.saved_proof = publish(owner.root,owner.fd,owner.source,self.socket_inode)
        except BaseException:
            self.server_close()
            raise

    def close_owned(self):
        from rdte.r81.restart import PROOF, check_close, proof_identity, syncdir
        root = self.sockpath.parent
        try:
            check_close(root, self.owner.fd, self.owner.source, self.saved_proof)
        except BaseException:
            self.server_close()
            raise
        super().close_owned()
        require(not os.path.lexists(self.sockpath), "SOCKET_STILL_PRESENT")
        require(proof_identity(root, self.saved_proof[-1]) == self.saved_proof,
                "PROOF_CHANGED_DURING_CLOSE")
        (root/PROOF).unlink()
        syncdir(root)

    def finish_request(self,request,client_address):
        ServiceHandler(request,client_address,self)

def arguments():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ("root","foundry","control"):p.add_argument("--"+name,type=Path,required=True)
    p.add_argument("--source",required=True)
    p.add_argument("--heartbeat",type=int,default=1)
    p.add_argument("--verbosity",choices=("error","info","debug"),default="info")
    return p.parse_args()

def main():
    a=arguments()
    try:
        gate(a.root,a.source)
        with owner_lease(a.root) as fd:
            owner=Owner(a.root,a.foundry,a.control,a.source,fd,a.heartbeat)
            server=None
            try:
                server=Service(owner,os.getenv("BTSE_R76_LOCAL_TOKEN",""),
                    Diagnostics(emit=lambda x:print(x,flush=True),verbosity=a.verbosity,
                                heartbeat_ms=a.heartbeat*1000))
                def stop(_signal,_frame):
                    owner.stopping.set()
                    threading.Thread(target=server.shutdown,daemon=True).start()
                signal.signal(signal.SIGTERM,stop)
                signal.signal(signal.SIGINT,stop)
                server.begin()
                owner.start()
                server.serve_forever(poll_interval=.1)
            finally:
                owner.stopping.set()
                if server:server.close_owned()
                owner.close()
        return 0
    except (Refused,HTTPRefused,RuntimeError,OSError,ValueError):
        print("R76_SERVICE_RECONCILIATION_REQUIRED",flush=True)
        return 2

if __name__=="__main__":
    raise SystemExit(main())
