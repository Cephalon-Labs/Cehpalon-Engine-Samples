"""Offline contract checks. No subprocess, model, downloads or live socket required."""

import math
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

import adapter
from adapter import Client, MODEL_ALIAS, local_server


def response(count=2):
    return {"model": MODEL_ALIAS, "usage": {"prompt_tokens": count},
            "data": [{"index": 0, "embedding": [3, 4] + [0] * 1022}]}


class EmbeddingTests(unittest.TestCase):
    def setUp(self):
        self.client = Client(1, "fixture")
        self.request = self.client._request = Mock()

    def test_exact_rendering_and_token_input(self):
        text = "Which policy applies?"
        for embed, rendered in (
            (self.client.embed_document, text),
            (self.client.embed_query,
             "Instruct: Given a question, retrieve relevant tenant policy passages.\nQuery: " + text),
        ):
            with self.subTest(rendered=rendered):
                self.request.reset_mock()
                self.request.side_effect = [{"tokens": [17, 19]}, response()]
                vector = embed(text)
                self.assertEqual(vector, [0.6, 0.8] + [0.0] * 1022)
                self.assertEqual(self.request.call_count, 2)
                self.assertEqual(self.request.call_args_list[0].args, ("/tokenize", {
                    "content": rendered, "add_special": False, "parse_special": False,
                }))
                self.request.assert_called_with("/v1/embeddings", {
                    "model": MODEL_ALIAS, "input": [17, 19], "encoding_format": "float",
                    "truncate": False,
                })

    def test_tokenizer_allows_longer_documents_for_chunking(self):
        ids = list(range(480))
        self.request.side_effect = [{"tokens": ids}, {"content": "policy"}]
        self.assertEqual(self.client.tokenize("policy"), ids)
        self.assertEqual(self.client.detokenize(tuple(ids)), "policy")
        self.request.assert_called_with("/detokenize", {"tokens": ids})

    def test_reject_invalid_text_before_tokenization(self):
        for text in (None, "", " \t", "a" * 16385, "ก" * 5500):
            for embed in (self.client.embed_document, self.client.embed_query):
                with self.assertRaises(ValueError):
                    embed(text)
        self.request.assert_not_called()

    def test_malformed_tokenizer_output(self):
        for tokens in ([], [True], [-1], ["2"], None, [1] * 16385):
            self.request.return_value = {"tokens": tokens}
            with self.assertRaises(ValueError):
                self.client.tokenize("policy")

    def test_boundary(self):
        self.request.side_effect = [{"tokens": [2] * 256}, response(256)]
        self.assertEqual(math.hypot(*self.client.embed_document("full")), 1)

    def test_overflow_never_reaches_embeddings(self):
        for embed in (self.client.embed_query, self.client.embed_document):
            self.request.reset_mock()
            self.request.return_value = {"tokens": [2] * 257}
            with self.assertRaisesRegex(ValueError, "exceeds 256"):
                embed("long")
            self.request.assert_called_once()

    def test_reject_incomplete_or_unexpected_response(self):
        for extra in ({"model": "other"}, {"truncated": True}, {"usage": {}},
                      {"usage": {"prompt_tokens": 1}}, {"usage": {"prompt_tokens": 3}},
                      {"data": []}, {"data": response()["data"] * 2}):
            self.request.side_effect = [{"tokens": [1, 2]}, response() | extra]
            with self.assertRaises(ValueError):
                self.client.embed_document("policy")

    def test_reject_invalid_vector(self):
        for extra in ({"index": 1}, {"truncated": True}, {"embedding": [0] * 1024},
                      {"embedding": [1] * 1023}, {"embedding": [1] * 1025},
                      *({"embedding": [bad] + [1] * 1023}
                        for bad in (True, math.nan, math.inf, -math.inf, "0", None))):
            body = response()
            body["data"][0].update(extra)
            self.request.side_effect = [{"tokens": [1, 2]}, body]
            with self.assertRaises(ValueError):
                self.client.embed_query("policy")

    def test_hash_mismatch_stops_before_launch(self):
        with tempfile.TemporaryDirectory() as scratch, patch("adapter.subprocess.Popen") as launch:
            fake = Path(scratch) / "wrong.gguf"
            fake.write_bytes(b"fixture")
            with self.assertRaisesRegex(ValueError, "SHA-256 mismatch"):
                with local_server(fake, fake, fake, scratch):
                    self.fail("Unexpected launch")
            launch.assert_not_called()

    def test_redirect_is_rejected_and_connection_closed(self):
        with patch("adapter.http.client.HTTPConnection") as connect:
            conn = connect.return_value
            conn.getresponse.return_value.status = 302
            with self.assertRaisesRegex(RuntimeError, "HTTP 302"):
                Client(1234, "fixture").tokenize("policy")
            connect.assert_called_once_with("127.0.0.1", 1234, timeout=30)
            conn.close.assert_called_once()

    def test_startup_failure_reaps_process_and_removes_key(self):
        with (tempfile.TemporaryDirectory() as scratch,
              patch("adapter._verify"), patch("adapter._prepare"),
              patch("adapter.socket.socket"), patch("adapter.subprocess.Popen") as launch,
              patch("adapter._ready", side_effect=TimeoutError)):
            process = launch.return_value
            process.poll.return_value = None
            process.wait.side_effect = [adapter.subprocess.TimeoutExpired("fixture", 10), -9]
            with self.assertRaises(TimeoutError):
                with local_server("fixture", "fixture", "fixture", scratch):
                    self.fail("Unexpected server readiness")
            process.terminate.assert_called_once()
            process.kill.assert_called_once()
            self.assertEqual(process.wait.call_count, 2)
            self.assertEqual(list(Path(scratch).iterdir()), [])


if __name__ == "__main__":
    unittest.main()
