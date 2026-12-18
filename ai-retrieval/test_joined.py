"""Negative controls for the observer itself. No service, model or network required."""
import copy
import unittest
from unittest.mock import Mock

import joined as j


class ObservationTests(unittest.TestCase):
    def setUp(self):
        self.client = j.ScriptedClient()
        self.points = j.corpus(self.client)
        self.forward = Mock()
        self.observer = j.Observer(self.client, self.points, self.forward)
        _, result = self.observer.handle("/v1/query", {"question": j.QUESTIONS["A"]})
        self.body = {"query": result["vector"], "using": "policy_v1", "limit": 5,
                     "params": {"exact": True}, "with_payload": True, "with_vector": False,
                     "filter": {"must": [{"key": "tenant", "match": {"value": "A"}}]}}
        self.hits = [{"id": p["id"], "score": score, "payload": p["payload"].copy()}
                     for score, p in j.oracle(self.points, "A", self.body["query"])]
        self.forward.return_value = {"points": self.hits}

    def test_scoped_match_and_single_use(self):
        status, result = self.observer.handle(j.SEARCH, self.body)
        self.assertEqual(status, 200)
        self.assertEqual(len(result["result"]["points"]), 5)
        self.forward.assert_called_once_with(self.body)
        with self.assertRaises(ValueError):
            self.observer.handle(j.SEARCH, self.body)

    def test_query_provenance_and_filter_before_forwarding(self):
        for change in ({"query": [1.0] + [0.0] * 1023}, {"filter": {}}, {"params": {"exact": 1}},
                       {"filter": {"must": [{"key": "tenant", "match": {"value": "B"}}]}},
                       {"limit": 6}, {"using": "other"}, {"with_vector": True}):
            with self.assertRaises(ValueError):
                self.observer.handle(j.SEARCH, self.body | change)
        self.forward.assert_not_called()

    def test_reject_tampered_payload(self):
        self.hits[-1]["payload"]["citation"] = "B/1"
        with self.assertRaises(ValueError):
            self.observer.handle(j.SEARCH, self.body)

    def test_reject_score_drift(self):
        self.hits[-1]["score"] += 0.01
        with self.assertRaises(ValueError):
            self.observer.handle(j.SEARCH, self.body)

    def test_reject_partial_result(self):
        self.hits.pop()
        with self.assertRaises(ValueError):
            self.observer.handle(j.SEARCH, self.body)

    def test_ambiguous_ranking(self):
        points = copy.deepcopy(self.points)
        points[0]["vector"] = points[1]["vector"]
        with self.assertRaises(ValueError):
            j.oracle(points, "A", self.body["query"])

    def test_duplicate_field(self):
        with self.assertRaises(ValueError):
            j.unique([("filter", {}), ("filter", {})])

    def test_overlength_excludes_inference(self):
        self.observer.wire = j.SEQUENCE[:4]
        before = self.client.inferences
        status, _ = self.observer.handle("/v1/query", {"question": j.QUESTIONS["long"]})
        self.assertEqual(status, 413)
        self.assertEqual(self.client.inferences, before)
