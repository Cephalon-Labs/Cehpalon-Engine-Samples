"""Offline controls for the HTTPS order API observer."""
import json
import os
import unittest
from live_api import read_line, unique, verify_response


class ApiTests(unittest.TestCase):
    def test_request_evidence(self):
        for status, active in [(201, True), (401, None), (403, True), (403, False), (503, None), (400, None)]:
            auth = status not in (401, 400)
            sample = dict(status=status, authenticated=auth, lookups=int(auth), active=active,
                          handlers=int(status == 201), opens=int(status == 201))
            args = (status, b"", "Bearer" if status == 401 else None)
            verify_response(*args, sample, status, active)
            for field in sample:
                with self.subTest(status=status, field=field), self.assertRaises(RuntimeError):
                    verify_response(*args, {**sample, field: not sample[field]}, status, active)

    def test_wrong_status_body_challenge_or_extra_field(self):
        sample = dict(status=401, authenticated=False, lookups=0, active=None, handlers=0, opens=0)
        for args in [(403, b"", "Bearer", sample), (401, b"details", "Bearer", sample),
                     (401, b"", None, sample), (401, b"", "Bearer", {**sample, "other": 1})]:
            with self.assertRaises(RuntimeError):
                verify_response(*args, 401, None)

    def test_incomplete_and_oversized_receipts(self):
        for data in [b"READY ", b"x" * 512 + b"\n"]:
            reader, writer = os.pipe()
            with os.fdopen(reader, "rb") as pipe, os.fdopen(writer, "wb", buffering=0) as sink:
                sink.write(data)
                with self.assertRaises(RuntimeError):
                    read_line(pipe, 0.2)

    def test_duplicate_receipt_field(self):
        with self.assertRaises(RuntimeError):
            json.loads('{"opens":1,"opens":0}', object_pairs_hook=unique)


if __name__ == "__main__":
    unittest.main()
