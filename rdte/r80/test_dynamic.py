"""Generated loopback only. Exercise a real dynamic owner and offline recovery."""
import base64
import hashlib
import json
import os
import select
import signal
import stat

from rdte.r75.custody import owner_lease, proc_occurrence
from rdte.r75.test_service import Fixtures as Offline
from rdte.r76.test_service import Fixtures


class Dynamic(Fixtures):
    # Keep HTTP calls on the service fixture and recovery in a separate process.
    cmd = Offline.cmd
    cli = Offline.call

    def interrupt_owner(self, task):
        own = self.root/task
        parent = self.process

        def witnessed():
            try:
                binding = json.loads((own/"worker-binding.json").read_bytes())
                lines = (own/"foundry.jsonl").read_bytes().splitlines()[1:]
                for line in lines:
                    event = json.loads(base64.b64decode(json.loads(line)["event_b64"]))
                    if event["event"] == "worker_heartbeat":
                        return binding
            except (FileNotFoundError, ValueError, KeyError):
                return False

        binding = self.wait(witnessed, timeout=15)
        self.assertEqual(binding["parent_pid"], parent.pid)
        pid = binding["pid"]
        fd = os.pidfd_open(pid)
        owned = False
        try:
            occ = proc_occurrence(pid)
            self.assertIsNotNone(occ)
            self.assertEqual(occ["parent"], parent.pid)
            self.assertEqual(occ["start_ticks"], binding["start_ticks"])
            owned = True
            signal.pidfd_send_signal(fd, signal.SIGSTOP)
            self.wait(lambda: (proc_occurrence(pid) or {}).get("state") == "T", timeout=3)
            parent.kill()
            self.assertEqual(parent.wait(timeout=5), -signal.SIGKILL)
            self.process = None
            self.assertFalse(select.select([fd], [], [], 0)[0])
            self.assertEqual(self.cli("recover", task, success=False), "CONTROLLER_LEASE_BUSY")
            row = self.cli("status", task)
            self.assertEqual((row["state"], row["attempt"]), ("RUNNING", 1))
            self.assertFalse((own/"recovery.json").exists())
            signal.pidfd_send_signal(fd, signal.SIGCONT)
            self.assertTrue(select.select([fd], [], [], 15)[0], "worker retirement deadline")
        finally:
            try:
                if owned and not select.select([fd], [], [], 0)[0]:
                    try:
                        signal.pidfd_send_signal(fd, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    self.assertTrue(select.select([fd], [], [], 5)[0], "worker cleanup deadline")
            finally:
                os.close(fd)

    def test_owner_death_offline_recovery_and_two_restarts(self):
        task, other = "job-0001", "job-0002"
        own = self.root/task
        sock = self.root/"btse-r76.sock"
        self.start()
        original = sock.lstat()
        self.assertEqual(self.admit(task)[0], 201)
        self.interrupt_owner(task)
        journal = (own/"foundry.jsonl").read_bytes()
        binding = (own/"worker-binding.json").read_bytes()
        prelaunch = (own/"prelaunch.json").read_bytes()
        # SIGKILL leaves a socket. Only the test fixture removes its witnessed
        # inode, after both processes retire and the original lease is available.
        with owner_lease(self.root):
            stale = sock.lstat()
            self.assertTrue(stat.S_ISSOCK(stale.st_mode))
            self.assertEqual(stale.st_uid, os.geteuid())
            self.assertTrue(os.path.samestat(original, stale))
            sock.unlink()
            self.assertFalse(os.path.lexists(sock))

        recovered = self.cli("recover", task)
        self.assertEqual(recovered["source"], self.source)
        self.assertEqual(recovered["binding_sha256"], hashlib.sha256(binding).hexdigest())
        self.assertTrue(recovered["prior_child_retired"] and recovered["lease_reacquired"])
        self.assertEqual((recovered["state"], recovered["attempt"]), ("UNKNOWN", 1))
        self.assertFalse(recovered["retry_authorized"] or recovered["native_admission"])
        receipt = (own/"recovery.json").read_bytes()
        tombstone = (own/"state"/"tasks.json").read_bytes()
        self.assertEqual(self.cli("recover", task), recovered)
        frozen = self.cli("status", task)
        self.assertEqual((frozen["state"], frozen["attempt"]), ("UNKNOWN", 1))
        self.assertEqual(frozen["history"], "UNRECONCILED_OR_NOT_STARTED")
        self.assertEqual(frozen["verified_bytes"], 0)
        self.assertFalse(frozen["retry_authorized"] or frozen["native_admission"])
        for restart in range(2):
            self.start()
            self.assertEqual(self.cli("recover", task, success=False), "CONTROLLER_LEASE_BUSY")
            code, existing = self.admit(task)
            self.assertEqual((code, existing["state"], existing["attempt"]), (200, "UNKNOWN", 1))
            if restart == 0:
                self.assertEqual(self.admit(other)[0], 201)
            completed = self.wait(lambda: self.completed(other))
            self.assertEqual(completed["attempt"], 1)
            self.wait(lambda: self.call("GET", "/healthz")[1]["active"] == 0)
            self.assertEqual(self.call("GET", "/v1/tasks/"+task+"/status"), (200, frozen))
            self.stop()
            self.assertEqual((own/"state"/"tasks.json").read_bytes(), tombstone)
            self.assertEqual((own/"prelaunch.json").read_bytes(), prelaunch)
            self.assertEqual((own/"worker-binding.json").read_bytes(), binding)
            self.assertEqual((own/"foundry.jsonl").read_bytes(), journal)
            self.assertEqual((own/"recovery.json").read_bytes(), receipt)
            self.assertFalse((own/"anchor.json").exists())
        self.retain([task, other])
        (self.out/(task+"-recovery.json")).write_bytes(receipt)
        for name in (task, other):
            for path in (self.root/name/"prelaunch.json", self.root/name/"state"/"tasks.json"):
                self.assertLessEqual(path.stat().st_size, 1024*1024)
                (self.out/(name+"-"+path.name)).write_bytes(path.read_bytes())
        (self.out/"dynamic.json").write_text(json.dumps({
            "classification": "HOSTED_DYNAMIC_OFFLINE_RECOVERY_NOT_NATIVE",
            "source": self.source, "child_lease_blocked_recovery": True,
            "owned_child_pidfd_retired": True, "fixture_socket_cleanup": "MATCHED_INODE_UNDER_LEASE",
            "restarts": 2, "states": {task: frozen, other: completed},
            "original_journal_sha256": hashlib.sha256(journal).hexdigest(),
            "native_admission": False, "retry_authorized": False,
        }, sort_keys=True, indent=2)+"\n")
