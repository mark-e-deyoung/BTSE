import io
import json
import unittest

from btse_s1 import MAX_INPUT_BYTES, Refusal, parse_json_bytes
from btse_s1.json_input import read_bounded
from tests.helpers import ALICE, ALPHA, ALPHA_HASH, ServiceCase, observe


class BoundedJson(unittest.TestCase):
    def refusal(self, data):
        with self.assertRaises(Refusal) as caught:
            parse_json_bytes(data)
        return caught.exception

    def test_size_checked_before_parsing(self):
        # Oversize AND malformed/deep/invalid-UTF-8: size must win, which
        # is only possible if the bound precedes decode and parse.
        for data in (b"{" * (MAX_INPUT_BYTES + 1),
                     b"\xff" * (MAX_INPUT_BYTES + 1),
                     b'{"a":"' + b"x" * MAX_INPUT_BYTES + b'"}'):
            self.assertEqual(self.refusal(data).code, "REQUEST_TOO_LARGE")
        exact = b'{"a":"' + b"x" * (MAX_INPUT_BYTES - 8) + b'"}'
        self.assertEqual(len(exact), MAX_INPUT_BYTES)
        self.assertIn("a", parse_json_bytes(exact))

    def test_refusal_matrix(self):
        cases = [
            (b"", "empty_input"), (b"\xff\xfe{}", "invalid_utf8"),
            (b"\xef\xbb\xbf{}", "invalid_utf8"), (b"{", "malformed_json"),
            (b"{} {}", "malformed_json"), (b"[1]", "input_not_object"),
            (b'"x"', "input_not_object"), (b"123", "input_not_object"),
            (b'{"a":1,"a":2}', "duplicate_json_key"),
            (b'{"a":{"b":1,"b":2}}', "duplicate_json_key"),
            (b'{"a":NaN}', "json_number_not_integer"),
            (b'{"a":Infinity}', "json_number_not_integer"),
            (b'{"a":1.5}', "json_number_not_integer"),
            (b'{"a":1e3}', "json_number_not_integer"),
            (b'{"a":' + b"9" * 20 + b"}", "json_integer_too_large"),
            ("not bytes", "input_not_bytes"),
        ]
        for data, reason in cases:
            with self.subTest(reason=reason):
                refusal = self.refusal(data)
                self.assertEqual((refusal.code, refusal.reason),
                                 ("INVALID_REQUEST", reason))

    def test_depth_bound_ignores_brackets_in_strings(self):
        deep = b'{"a":' + b"[" * 40 + b"]" * 40 + b"}"
        self.assertEqual(self.refusal(deep).reason, "json_too_deep")
        ok = json.dumps({"a": "[[[[{{{{" * 20, "b": 'quote \\" ]]]'}).encode()
        self.assertIn("a", parse_json_bytes(ok))
        at_bound = b'{"a":' + b"[" * 31 + b"1" + b"]" * 31 + b"}"
        self.assertIn("a", parse_json_bytes(at_bound))  # depth exactly 32

    def test_read_bounded_never_buffers_whole_stream(self):
        stream = io.BytesIO(b"x" * (MAX_INPUT_BYTES * 4))
        self.assertEqual(len(read_bounded(stream)), MAX_INPUT_BYTES + 1)


class AdmissionInput(ServiceCase):
    def test_bare_request_and_envelope(self):
        service = self.service(descriptors=[])
        envelope = {"schema": "btse-s1-admit/v1", "request": observe("e-1"),
                    "descriptor": ALPHA, "request_id": "req-envelope"}
        made = service.admit_bytes(ALICE, json.dumps(envelope).encode())
        self.assertEqual(made["task"]["state"], "QUEUED")
        bare = service.admit_bytes(ALICE, json.dumps(observe("e-2")).encode())
        self.assertEqual(bare["queue_sequence"], made["queue_sequence"] + 1)
        bad = {**envelope, "tracker": "x"}
        self.assertRefusal("UNKNOWN_FIELD", service.admit_bytes, ALICE,
                           json.dumps(bad).encode())

    def test_only_synthetic_infohashes(self):
        service = self.service()
        for infohash in ("0" * 40, "a" * 40, ALPHA_HASH[:-1] + "0"
                         if ALPHA_HASH[-1] != "0" else ALPHA_HASH[:-1] + "1"):
            refusal = self.assertRefusal(
                "POLICY_BLOCKED", service.admit, ALICE,
                observe("u-" + infohash[:4], infohash=infohash))
            self.assertEqual(refusal.reason, "synthetic_fixture_required")
        self.assertRefusal("INVALID_INFOHASH", service.admit, ALICE,
                           observe("bad", infohash="xyz"))
        mismatch = self.assertRefusal(
            "INVALID_REQUEST", service.admit, ALICE,
            observe("m-1", infohash="b" * 40), descriptor=ALPHA)
        self.assertEqual(mismatch.reason, "descriptor_infohash_mismatch")

    def test_magnet_reduced_hints_discarded_by_safe_name(self):
        service = self.service()
        magnet = (f"magnet:?xt=urn:btih:{ALPHA_HASH}"
                  "&tr=https%3A%2F%2Fexample.invalid%2Fannounce&dn=name"
                  "&x.pe=192.0.2.1&" + "y" * 60 + "=1")
        made = service.admit(ALICE, observe("mag-1", infohash=...,
                                            magnet=magnet))
        self.assertEqual(made["task"]["infohash"], ALPHA_HASH)
        self.assertEqual(made["discarded_magnet_hints"],
                         ["dn", "invalid_name", "tr"])
        audit_text = json.dumps(service.audit(ALICE))
        for secret in ("example.invalid", "192.0.2.1", ALPHA_HASH, "mag-1"):
            self.assertNotIn(secret, audit_text)
        self.assertRefusal("INVALID_MAGNET", service.admit, ALICE,
                           observe("mag-2", infohash=..., magnet="magnet:?dn=x"))

    def test_descriptor_refusals_and_fixture_conflict(self):
        service = self.service(descriptors=[])
        variants = [
            {**ALPHA, "tracker": "x"},
            {**ALPHA, "observation": "pieces_observed"},
            {**ALPHA, "piece_length": True},
            {**ALPHA, "files": []},
            {**ALPHA, "files": [{"display_name": "x", "size_bytes": 0}]},
            {**ALPHA, "files": [{"display_name": "a\nb", "size_bytes": 1}]},
            {**ALPHA, "files": [{"display_name": "x", "size_bytes": 1,
                                 "path": "/tmp/x"}]},
        ]
        for index, descriptor in enumerate(variants):
            with self.subTest(index=index):
                with self.assertRaises(Refusal):
                    service.admit(ALICE, observe(f"d-{index}"),
                                  descriptor=descriptor)
        service.admit(ALICE, observe("d-ok"), descriptor=ALPHA)
        changed = {**ALPHA, "piece_length": 2048}
        from btse_s1 import descriptor_infohash
        self.assertRefusal(
            "CONFLICT", service.admit, ALICE,
            observe("d-conflict", infohash=descriptor_infohash(changed)),
            descriptor=changed)

    def test_malformed_input_audited_without_content(self):
        service = self.service()
        self.assertRefusal("INVALID_REQUEST", service.admit_bytes, ALICE,
                           b'{"infohash": "secret-looking"')
        self.assertRefusal("REQUEST_TOO_LARGE", service.admit_bytes, ALICE,
                           b"x" * (MAX_INPUT_BYTES + 1))
        events = service.audit(ALICE)
        self.assertEqual([e["outcome"] for e in events],
                         ["INVALID_REQUEST", "REQUEST_TOO_LARGE"])
        self.assertNotIn("secret-looking", json.dumps(events))

    def test_unknown_request_fields_and_routes_refused(self):
        service = self.service()
        for field in ("route", "interface", "proxy", "tracker", "credential",
                      "token", "placement", "vantage"):
            with self.subTest(field=field):
                self.assertRefusal("UNKNOWN_FIELD", service.admit, ALICE,
                                   observe("f-" + field, **{field: "x"}))
