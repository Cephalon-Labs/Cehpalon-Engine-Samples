"""Offline regression tests for the retry controls."""
import unittest

from order_retry import ORDER, expected_ledger, verify


class RetryTests(unittest.TestCase):
    def test_tenant_local_keys_reuse_only_the_identifier(self):
        empty = expected_ledger([])
        first = expected_ledger([("A", 2)])
        both = expected_ledger([("A", 2), ("B", 3)])
        self.assertEqual((empty["orders"], empty["outbox"]), ([], []))
        self.assertEqual(both["orders"], [["A", ORDER, "fixture-sku", 2, "pending", 0],
                                          ["B", ORDER, "fixture-sku", 3, "pending", 0]])
        self.assertEqual(first["outbox"], both["outbox"][:1])
        self.assertEqual(both["outbox"][0][1:4], both["outbox"][1][1:4])
        self.assertEqual([row[4] for row in both["outbox"]], [2, 3])
        self.assertEqual(empty["stock"], both["stock"])
        self.assertEqual(both["inbox"], [])

    def test_retry_receipt_requires_key_location_and_precise_observations(self):
        for status, active, outcome in ((201, True, "Created"), (201, True, "Replayed"), (409, True, "Conflict"),
                                        (403, True, None), (403, False, None), (400, None, None)):
            key = ORDER if status == 201 else None
            path = f"/tenants/A/orders/{ORDER}" if status == 201 else None
            entered = int(status in (201, 409))
            observation = dict(status=status, authenticated=True, lookups=int(active is not None), active=active,
                               handlers=entered, opens=entered)
            receipt = dict(observation=observation, outcome=outcome)
            args = [status, key, path, b"", receipt, "A", status, outcome, active]
            verify(*args)
            for index, wrong in [(0, 500), (1, "wrong"), (2, f"/tenants/B/orders/{ORDER}"), (3, b"leak"),
                                 (4, dict(receipt, outcome="unknown"))]:
                with self.subTest(status=status, index=index), self.assertRaises(RuntimeError):
                    verify(*args[:index], wrong, *args[index+1:])
            for field in observation:
                with self.subTest(status=status, field=field), self.assertRaises(RuntimeError):
                    damaged = {**observation, field: not observation[field]}
                    verify(*args[:4], dict(receipt, observation=damaged), *args[5:])


if __name__ == "__main__":
    unittest.main()
