"""Bounded Linux fixture supervision. R76 alone owns service and task custody."""
import json
import os
import signal
import subprocess
import sys
import threading
import time

def main():
    if os.getenv("BTSE_R76_GENERATED_ONLY") != "1":
        return 2
    stopping = threading.Event()
    def stop(signum, frame):
        stopping.set()
    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    start = time.monotonic()
    def emit(event, **fields):
        print(json.dumps(dict(event=event, generation=generation,
                              elapsed_ms=int((time.monotonic()-start)*1000),
                              task_retry_authorized=False, **fields)), flush=True)
    for generation in range(1,4):
        if stopping.is_set():
            emit("stopped")
            return 0
        child = subprocess.Popen([sys.executable,"-m","rdte.r76.service",*sys.argv[1:]],
                                 stdout=subprocess.DEVNULL)
        try:
            emit("spawn", pid=child.pid)
            while child.poll() is None:
                if stopping.wait(1):
                    child.terminate()
                    try:
                        child.wait(timeout=80)
                    except subprocess.TimeoutExpired:
                        emit("stop_timeout")
                        return 4
                    break
                if child.poll() is None:
                    emit("heartbeat", pid=child.pid, scope="process_only")
            code=child.returncode
            emit("exit", code=code)
        finally:
            if child.poll() is None:
                child.kill()
                child.wait()
        if stopping.is_set() or code == 0:
            emit("stopped" if code==0 else "stop_failed")
            return 0 if code==0 else 2
        if code != -signal.SIGKILL:
            emit("reconciliation_required")
            return 2
        if generation==3:
            emit("budget_exhausted")
            return 3
        delay=.25*generation
        emit("restart_pending", delay_ms=int(delay*1000))
        stopping.wait(delay)

if __name__=="__main__":
    sys.exit(main())
