import io
import json

from btse_s1.cli import main
from tests.helpers import ALPHA_HASH, ServiceCase, observe

NOW = "2026-12-17T10:00:00Z"
ALL = "observe,acquire,read,cancel"


class Cli(ServiceCase):
    def cli(self, *args, stdin=b"", engine="fake"):
        out, err = io.StringIO(), io.StringIO()
        code = main(["--root", str(self.root), "--engine", engine,
                     "--now", NOW, *args],
                    stdin=io.BytesIO(stdin), stdout=out, stderr=err)
        return code, out.getvalue(), err.getvalue()

    def test_stdin_admit_run_read_queue_audit(self):
        code, out, _ = self.cli(
            "admit", "--principal", "alice", "--scopes", ALL,
            stdin=json.dumps(observe("cli-1", want_metadata=True)).encode())
        self.assertEqual(code, 0)
        task_id = json.loads(out)["task"]["task_id"]
        code, out, _ = self.cli("run-next")
        self.assertEqual(json.loads(out)["task"]["state"], "VERIFIED")
        code, out, _ = self.cli("read", "--principal", "alice",
                                "--scopes", "read", "--task-id", task_id)
        self.assertEqual(json.loads(out)["result"]["evidence_level"],
                         "METADATA_VERIFIED")
        code, out, _ = self.cli("queue", "--principal", "alice",
                                "--scopes", "read")
        self.assertEqual(len(json.loads(out)["queue"]), 1)
        code, out, _ = self.cli("audit", "--principal", "alice",
                                "--scopes", "read")
        self.assertNotIn(ALPHA_HASH, out)

    def test_file_input_and_byte_bound(self):
        path = self.root.parent / "request.json"
        path.write_text(json.dumps(observe("cli-file")))
        code, out, _ = self.cli("admit", "--principal", "alice",
                                "--scopes", ALL, "--input", str(path))
        self.assertEqual(code, 0)
        path.write_bytes(b"{" + b"x" * 20_000)
        code, _, err = self.cli("admit", "--principal", "alice",
                                "--scopes", ALL, "--input", str(path))
        self.assertEqual(code, 2)
        self.assertEqual(json.loads(err)["refusal"]["code"], "REQUEST_TOO_LARGE")
        code, _, err = self.cli("admit", "--principal", "alice", "--scopes", ALL,
                                "--input", str(self.root.parent / "absent.json"))
        self.assertEqual(json.loads(err)["refusal"]["reason"], "input_unreadable")

    def test_refusals_exit_2_with_stable_codes(self):
        code, _, err = self.cli("admit", "--principal", "alice", "--scopes",
                                "read", stdin=json.dumps(observe("cli-x")).encode())
        self.assertEqual((code, json.loads(err)["refusal"]["code"]),
                         (2, "SCOPE_DENIED"))
        code, _, err = self.cli("admit", "--principal", "alice", "--scopes", ALL,
                                stdin=b"\xff\xfe")
        self.assertEqual(json.loads(err)["refusal"]["reason"], "invalid_utf8")
        code, out, _ = self.cli("admit", "--principal", "alice", "--scopes", ALL,
                                stdin=json.dumps(observe("cli-y")).encode(),
                                engine="refusing")
        task_id = json.loads(out)["task"]["task_id"]
        code, _, err = self.cli("run-next", engine="refusing")
        self.assertEqual(json.loads(err)["refusal"]["code"],
                         "ENGINE_NOT_AVAILABLE")
        code, out, _ = self.cli("cancel", "--principal", "alice",
                                "--scopes", "cancel", "--task-id", task_id)
        self.assertEqual(json.loads(out)["state"], "CANCELLED")

    def test_fixtures_and_capabilities(self):
        code, out, _ = self.cli("fixtures")
        fixtures = json.loads(out)
        self.assertEqual(len(fixtures), 4)
        self.assertIn(ALPHA_HASH, [f["infohash"] for f in fixtures])
        code, out, _ = self.cli("capabilities")
        caps = json.loads(out)
        self.assertEqual((caps["tier"], caps["network"], caps["transport"]),
                         ("L0", False, None))
