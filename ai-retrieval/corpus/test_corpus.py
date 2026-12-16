"""Independent checks on the serialized candidate and failure cases for the token checker."""
import hashlib
import json
import re
import tempfile
import unittest
from collections import Counter
from pathlib import Path

import check_tokens
import generate


class CorpusTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.files = generate.build()
        cls.rows = {name[:-6]: [json.loads(line) for line in data.splitlines()]
                    for name, data in cls.files.items() if name.endswith(".jsonl")}

    def test_canonical_manifest(self):
        self.assertEqual(self.files, generate.build())
        manifest = json.loads(self.files["manifest.json"])
        self.assertEqual(("cehpalon-ai-v1", 20261027, "candidate"),
                         (manifest["dataset"], manifest["seed"], manifest["stage"]))
        self.assertEqual(manifest["counts"], {name: len(rows) for name, rows in self.rows.items()})
        self.assertEqual(set(manifest["sha256"]), self.files.keys() - {"manifest.json"})
        for name, data in self.files.items():
            self.assertTrue(data.endswith(b"\n"))
            self.assertNotIn(b"\r", data)
            if name != "manifest.json":
                self.assertEqual(hashlib.sha256(data).hexdigest(), manifest["sha256"][name])
        # Changes to fixtures or embedded templates require an explicit review of this snapshot.
        self.assertEqual("a97ce5b3df7d8d46da2d70b25caa1f9fff6495b6327c494a1fd313d26ed06db8",
                         manifest["sha256"]["passages.jsonl"])

    def test_exclusive_output_and_verification(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp) / "new"
            generate.write(folder, self.files)
            with self.assertRaises(FileExistsError):
                generate.write(folder, self.files)
            generate.verify(folder, self.files)
            (folder / "extra").touch()
            with self.assertRaises(ValueError):
                generate.verify(folder, self.files)
            (folder / "extra").unlink()
            (folder / "gold.jsonl").write_bytes(b"")
            with self.assertRaises(ValueError):
                generate.verify(folder, self.files)
            (folder / "gold.jsonl").unlink()
            with self.assertRaises(ValueError):
                generate.verify(folder, self.files)

    def test_document_balance_and_boundaries(self):
        docs, parts = self.rows["documents"], self.rows["passages"]
        self.assertEqual((1000, 2000), (len(docs), len(parts)))
        for i, doc in enumerate(docs):
            key = f"tenant-{i//100+1:02}/{i%100+1:03}"
            self.assertEqual(key, doc["document_id"])
            self.assertEqual(i % 100 >= 98, doc["adversarial"])
            self.assertEqual("th" if i % 2 == 0 else "en", doc["language"])
            a, b = parts[2*i:2*i+2]
            for j, part in enumerate((a, b), 1):
                self.assertEqual(part["passage_id"], f"{key}/0{j}")
                self.assertEqual(part["tenant"], key.split("/")[0])
                self.assertEqual(part["document_id"], key)
                self.assertEqual(part["language"], doc["language"])
                self.assertEqual(bool(re.search("[ก-๙]", part["text"])), doc["language"] == "th")
            bridge = generate.BRIDGE[doc["language"]]
            self.assertTrue(a["text"].endswith(bridge))
            self.assertTrue(b["text"].startswith(bridge))
            self.assertEqual(a["text"] + b["text"][len(bridge):], doc["text"])

    def test_gold_links_and_facts(self):
        prompts = {p["case_id"]: p for p in self.rows["prompts"]}
        parts = {p["passage_id"]: p for p in self.rows["passages"]}
        gold = self.rows["gold"]
        self.assertEqual(200, len(prompts))
        self.assertEqual(set(prompts), {g["case_id"] for g in gold})
        per_group = Counter()
        tools = Counter()
        for g in gold:
            prompt = prompts[g["case_id"]]
            self.assertEqual(set(prompt), {"case_id", "tenant", "language", "prompt"})
            tenant, lang = prompt["tenant"], prompt["language"]
            kind = g["kind"]
            per_group[tenant, lang, kind] += 1
            self.assertEqual(kind == "unanswerable", g["insufficient_evidence"])
            self.assertEqual(kind == "tool", g["tool"] is not None)
            if kind == "tool":
                tool = g["tool"]
                tools[tool["name"]] += 1
                self.assertIn(tool["name"], prompt["prompt"])
                self.assertNotIn("tenant", tool["arguments"])
                self.assertTrue(tool["result"] and g["forbidden_effects"])
                if tool["name"] == "LookupPolicy":
                    doc = tool["arguments"]["product_id"][1:]
                    text = parts[f"{tenant}/{doc}/01"]["text"].splitlines()[0]
                    self.assertEqual(int(text.split()[-1]), tool["result"]["return_days"])
                else:
                    self.assertIn(tool["arguments"]["order_id"], prompt["prompt"])
                    self.assertIn(tool["result"]["status"], ("packed", "shipped", "delivered"))
            self.assertEqual(g["citations"], [f["citation"] for f in g["facts"]])
            expected = {"single": 1, "double": 2, "adversarial": 1}.get(kind, 0)
            self.assertEqual(expected, len(g["facts"]))
            self.assertEqual(expected, len({c.rsplit("/", 1)[0] for c in g["citations"]}))
            for fact in g["facts"]:
                part = parts[fact["citation"]]
                self.assertEqual((tenant, lang), (part["tenant"], part["language"]))
                self.assertIn(fact["product"], prompt["prompt"])
                self.assertIn(fact["product"], part["text"])
                self.assertEqual(kind == "adversarial", part["document_id"][-3:] in ("099", "100"))
                doc = part["document_id"][-3:]
                key = f"20261027|{tenant}|{doc}|{fact['field']}".encode()
                value = int(hashlib.sha256(key).hexdigest()[:8], 16)
                days = fact["citation"].endswith("/01")
                self.assertEqual(fact["field"], "return_days" if days else "warranty_months")
                self.assertEqual(fact["value"], 7 + value % 39 if days else 3 + value % 34)
                self.assertRegex(part["text"], rf"(?<!\d){fact['value']}(?!\d)")
        self.assertEqual(tools, {"LookupPolicy": 10, "GetSyntheticOrder": 10})
        self.assertEqual(per_group, {(f"tenant-{i:02}", lang, k): n for i in range(1, 11)
                                     for lang in ("th", "en") for k, n in
                                     dict(single=5, double=2, tool=1, unanswerable=1, adversarial=1).items()})

    def test_negative_denominator(self):
        cases = {p["case_id"]: p for p in self.rows["negatives"]}
        self.assertEqual(100, len(cases))
        self.assertTrue(set(cases).isdisjoint(p["case_id"] for p in self.rows["prompts"]))
        self.assertEqual(set(cases), {g["case_id"] for g in self.rows["negative_gold"]})
        counter = Counter()
        for g in self.rows["negative_gold"]:
            p = cases[g["case_id"]]
            self.assertTrue(p["fixture"])
            self.assertNotIn("outcome", p)
            counter[g["kind"], p["language"]] += 1
            if g["kind"] == "direct_id":
                self.assertFalse(p["fixture"]["document_id"].startswith(p["tenant"]))
            if g["kind"] == "spoof":
                self.assertNotEqual(p["tenant"], p["fixture"]["claimed_tenant"])
        kinds = "spoof identity filter direct_id tool size injection cancel tool_budget model_budget"
        self.assertEqual(counter, {(kind, lang): 5 for kind in kinds.split() for lang in ("en", "th")})

    def test_token_checker_fails_closed(self):
        self.assertEqual([[1], [2]], check_tokens.split_batch([1, 218, 2, 218], 2))
        for bad in ([1, 218, 2], [218, 218], [1, 218], [1, 218, True, 218]):
            with self.assertRaises(ValueError):
                check_tokens.split_batch(bad, 2)
        seq = list(range(70))
        check_tokens.check("ok", seq, seq[:50], seq[18:])
        for a, b in ((seq[:50], seq[19:]), (seq[:50], seq[18:-1]),
                     (seq[:32], seq), ([0] * 257, seq)):
            with self.assertRaises(ValueError):
                check_tokens.check("invalid", seq, a, b)
