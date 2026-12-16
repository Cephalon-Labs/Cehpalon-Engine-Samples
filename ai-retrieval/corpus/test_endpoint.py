import unittest
from unittest.mock import Mock

import check_endpoint


class EndpointTests(unittest.TestCase):
    def test_counts_and_token_order(self):
        client = Mock()
        client.tokenize.side_effect = [[1], [3, 2], [2, 3]]
        self.assertEqual(check_endpoint.compare(client, ["a", "b"], [[1], [3, 2]]),
                         {"inputs": 2, "min_tokens": 1, "max_tokens": 2})
        with self.assertRaises(ValueError):
            check_endpoint.compare(client, ["b"], [[3, 2]])

    def test_incomplete_or_oversize_reference(self):
        client = Mock()
        for texts, tokens in [([], []), (["a"], []), (["a"], [[], []]), (["a"], [[]]), (["a"], [[1] * 257])]:
            with self.subTest(size=len(tokens)), self.assertRaises(ValueError):
                client.tokenize.return_value = tokens[0] if tokens else []
                check_endpoint.compare(client, texts, tokens)
