"""Offline controller checks. No real credentials or services are required."""
import os
import sys
import unittest
from unittest.mock import Mock

from live_worker import ACTIVE, INACTIVE, READY, exchange, read_gate


class WorkerGateTests(unittest.TestCase):
    def test_complete_gate_keeps_subsequent_bytes(self):
        reader, writer = os.pipe()
        with os.fdopen(reader, "rb") as pipe, os.fdopen(writer, "wb", buffering=0) as output:
            output.write(READY + b"unexpected")
            read_gate(pipe, 1)
            self.assertEqual(pipe.read(10), b"unexpected")

    def test_partial_line_has_a_deadline(self):
        reader, writer = os.pipe()
        with os.fdopen(reader, "rb") as pipe, os.fdopen(writer, "wb", buffering=0) as output:
            output.write(ACTIVE + b"REVOKE")
            with self.assertRaisesRegex(RuntimeError, "timed out"):
                read_gate(pipe, 0.1)

    def test_wrong_or_incomplete_gate_never_revokes(self):
        for gate in (b"", b"REVOKE_READY\n", INACTIVE, ACTIVE):
            with self.subTest(gate=gate):
                revoke = Mock()
                command = [sys.executable, "-c", f"import sys;sys.stdin.readline();sys.stdout.buffer.write({gate!r})"]
                with self.assertRaises(RuntimeError):
                    exchange(command, {}, "fixture", "key", revoke)
                revoke.assert_not_called()

    def test_handshake_and_exit_code(self):
        revoke = Mock()
        child = """
import json, sys
data = json.loads(sys.stdin.readline())
if data != {"token": "fixture", "kid": "key"}:
    sys.exit(1)
print("SESSION_ACTIVE", flush=True)
print("REVOKE_READY", flush=True)
if sys.stdin.readline().strip() != "REVOKED":
    sys.exit(2)
print("SESSION_INACTIVE")
sys.exit(77)
"""
        code, output = exchange([sys.executable, "-c", child], {}, "fixture", "key", revoke)
        self.assertEqual((code, output), (77, INACTIVE))
        revoke.assert_called_once_with()

    def test_admin_failure_terminates_waiting_worker(self):
        child = "import sys;sys.stdin.readline();print('SESSION_ACTIVE\\nREVOKE_READY',flush=True);sys.stdin.readline()"
        with self.assertRaisesRegex(RuntimeError, "admin failure"):
            exchange([sys.executable, "-c", child], {}, "fixture", "key",
                     Mock(side_effect=RuntimeError("admin failure")))

    def test_stderr_is_not_a_denial_or_part_of_the_error(self):
        child = "import sys;sys.stdin.readline();print('private detail',file=sys.stderr)"
        with self.assertRaisesRegex(RuntimeError, "^Worker reported a failure$"):
            exchange([sys.executable, "-c", child], {}, "fixture", "key", None)


if __name__ == "__main__":
    unittest.main()
