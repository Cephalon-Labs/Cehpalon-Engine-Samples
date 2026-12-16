"""Bounded local embedding smoke. No corpus or network downloads."""

import argparse
import hashlib
import json
import math
from pathlib import Path
import signal

from adapter import (ARCHIVE_SHA256, DIMENSIONS, LIBGOMP_SHA256, MODEL_ALIAS,
                     MODEL_SHA256, QUERY_PREFIX, SERVER_SHA256, TOKEN_LIMIT, local_server)


CASES = {
    "en": ("The policy requires a review every year.", "How often is a review required?"),
    "th": ("นโยบายกำหนดให้ทบทวนทุกปี", "ต้องทบทวนนโยบายบ่อยเพียงใด"),
}


def check(client):
    passed = []
    vectors = []
    for language, (document, question) in CASES.items():
        for kind, text, rendered, embed in (
            ("document", document, document, client.embed_document),
            ("query", question, QUERY_PREFIX + question, client.embed_query),
        ):
            ids = client.tokenize(rendered)
            if client.detokenize(ids) != rendered:
                raise ValueError("Tokenizer round trip failed")
            vector = embed(text)
            if len(vector) != DIMENSIONS or not math.isclose(math.hypot(*vector), 1.0):
                raise ValueError("Embedding dimensions or normalization failed")
            if vector in vectors:
                raise ValueError("Unexpected duplicate embedding")
            vectors.append(vector)
            passed.append({"language": language, "kind": kind, "tokens": len(ids)})

    boundary = " a" * TOKEN_LIMIT
    if len(client.tokenize(boundary)) != TOKEN_LIMIT:
        raise ValueError("Token boundary changed")
    client.embed_document(boundary)
    if len(client.tokenize(boundary + " a")) != TOKEN_LIMIT + 1:
        raise ValueError("Over-limit token fixture changed")
    for embed, text in ((client.embed_document, boundary + " a"), (client.embed_query, boundary)):
        try:
            embed(text)
        except ValueError as error:
            if str(error) != "Rendered input exceeds 256 tokens":
                raise
        else:
            raise ValueError("Over-limit input was accepted")
    return passed


def stop(signum, frame):
    raise SystemExit(128 + signum)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("model", "archive", "libgomp", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    args.output.mkdir(mode=0o700, parents=True, exist_ok=False)
    signal.signal(signal.SIGTERM, stop)
    with local_server(args.model, args.archive, args.libgomp, args.output) as client:
        cases = check(client)
    report = {
        "status": "passed", "scope": "local-embedding-smoke", "model": MODEL_ALIAS,
        "sha256": {"model": MODEL_SHA256, "archive": ARCHIVE_SHA256,
                   "libgomp": LIBGOMP_SHA256, "server": SERVER_SHA256,
                   "queryPrefix": hashlib.sha256(QUERY_PREFIX.encode("utf-8")).hexdigest()},
        "dimensions": DIMENSIONS, "pooling": "last", "normalization": "L2",
        "tokenLimit": TOKEN_LIMIT, "cases": cases, "boundaryAccepted": True,
        "oversizedDocumentRejected": True, "oversizedRenderedQueryRejected": True,
    }
    with (args.output / "report.json").open("x", encoding="utf-8") as file:
        json.dump(report, file, indent=2)
        file.write("\n")
    print("Passed local embedding smoke with four bilingual cases and token boundary controls.")


if __name__ == "__main__":
    main()
