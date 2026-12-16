"""Compare each candidate input with the pinned embedding server tokenizer. No inference."""
import argparse
import json
from pathlib import Path
import signal
import sys
import tempfile

import check_tokens
import generate

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "embedding"))
import adapter


def compare(client, texts, reference):
    if not texts or len(texts) != len(reference):
        raise ValueError("Incomplete tokenizer reference")
    lengths = []
    for index, (text, expected) in enumerate(zip(texts, reference)):
        actual = client.tokenize(text)
        if actual != expected or not 0 < len(actual) <= adapter.TOKEN_LIMIT:
            raise ValueError(f"Token mismatch or limit exceeded at input {index}")
        lengths.append(len(actual))
    return {"inputs": len(texts), "min_tokens": min(lengths), "max_tokens": max(lengths)}


def run(args):
    files = generate.build()
    generate.verify(args.corpus, files)
    if (adapter.MODEL_SHA256 != generate.MODEL_SHA or
            adapter.QUERY_PREFIX != f"Instruct: {generate.QUERY}\nQuery: " or
            adapter.TOKEN_LIMIT != generate.CHUNKING["maximum_tokens"]):
        raise ValueError("Adapter and corpus contracts differ")
    texts = [json.loads(row)["text"] for row in files["passages.jsonl"].splitlines()]
    queries = [adapter.QUERY_PREFIX + json.loads(row)["prompt"]
               for name in ("prompts", "negatives") for row in files[name + ".jsonl"].splitlines()]
    reference = check_tokens.tokenize(args.runtime, args.model, texts + queries)
    with tempfile.TemporaryDirectory() as temp:
        with adapter.local_server(args.model, args.archive, args.libgomp, temp) as client:
            passages = compare(client, texts, reference[:len(texts)])
            rendered = compare(client, queries, reference[len(texts):])
    return dict(scope="tokenizer-parity", manifest_sha256=generate.digest(files["manifest.json"]),
                server_sha256=adapter.SERVER_SHA256, tokenizer_sha256=check_tokens.RUNTIME["llama-tokenize"],
                query_prefix_sha256=generate.digest(adapter.QUERY_PREFIX.encode()),
                passages=passages, rendered_prompts=rendered)


def stop(signum, frame):
    raise SystemExit(128 + signum)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("corpus", "runtime", "model", "archive", "libgomp"):
        parser.add_argument("--" + name, type=Path, required=True)
    signal.signal(signal.SIGTERM, stop)
    print(json.dumps(run(parser.parse_args()), sort_keys=True))
