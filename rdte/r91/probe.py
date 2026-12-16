"""Read back the generated Unix socket from outside the container."""
import http.client
import json
import os
import socket
import sys
import time
from pathlib import Path

class Client(http.client.HTTPConnection):
    def connect(self):
        self.sock=socket.socket(socket.AF_UNIX)
        self.sock.settimeout(8)
        self.sock.connect(str(Path(sys.argv[1])/"btse-r76.sock"))

def call(method,path,auth=True):
    c=Client("localhost")
    try:
        token=os.environ["BTSE_R76_LOCAL_TOKEN"] if auth else "invalid"
        c.request(method,path,headers={"Authorization":"Bearer "+token})
        r=c.getresponse()
        return r.status,json.loads(r.read())
    finally:
        c.close()

def wait(check):
    end=time.monotonic()+70
    while time.monotonic()<end:
        try:
            row=check()
            if row:return row
        except (ConnectionRefusedError,FileNotFoundError):
            pass
        time.sleep(.15)
    raise RuntimeError("deadline")

def verified(path):
    code,row=call("GET",path+"/status")
    if code==200 and row["state"]=="VERIFIED":
        if (row["attempt"],row["verified_bytes"],row["digest"])!=(1,2107384,"96cbb5fd8b5f41ef241030923772c963b356c37e16cee41dc01f3de891d15caf"):
            raise RuntimeError("workload drift")
        return row["task"]

wait(lambda:call("GET","/healthz")[0]==200)
if call("GET","/healthz",False)[0]!=401:raise RuntimeError("unexpected health access")
phase=int(sys.argv[2])
for i in range(1,phase*4+1):
    path="/v1/tasks/job-%04d"%i
    if call("PUT",path)[0]!=(200 if i<=(phase-1)*4 else 201):
        raise RuntimeError("admission mismatch")
for i in range(1,phase*4+1):
    wait(lambda:verified("/v1/tasks/job-%04d"%i))
wait(lambda:call("GET","/healthz")[1]["active"]==0)
if phase==3:
    if call("PUT","/v1/tasks/job-0013")!=(409,{"error":"STAGE_BUDGET"}):
        raise RuntimeError("stage limit not enforced")
    if (Path(sys.argv[1])/"job-0013").exists():
        raise RuntimeError("refused task persisted")
print(json.dumps(call("GET","/healthz")[1]))
