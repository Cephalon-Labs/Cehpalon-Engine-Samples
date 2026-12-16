"""Check candidate boundaries with a local Linux llama.cpp build 11669 and Qwen GGUF."""
import argparse
import hashlib
import json
import subprocess
from pathlib import Path

import generate

RUNTIME = {
    "llama-tokenize": "10dfb17e6c44071e50df872fd898d77c6c2445cb049324b4ecdbecab52c9495a",
    "libllama.so.0": "522213ae6b6019ba8d2673e9254990c52f0a1a5fb047c75bfb93be1b34fad839",
    "libllama-common.so.0": "462f7e9ce1c4c537533f1d4530b37201452599d90128c3c602507b315934e795",
    "libggml.so.0": "8643a58bb37af6fb153e2ea98b48efa227855725ee51c05f4ca76b9867956463",
    "libggml-base.so.0": "2c6ac9a8ae7c1455382c50587fe7d275e0607dfdaec4dcdb18689f31f6174c65",
    "../lib/libgomp.so.1": "d46f9225c1883039e8a6853e6d96ca1af11d034ce186a090952e4a7c8a7c2fdc",
}


def pin(path, expected):
    h = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            h.update(block)
    if h.hexdigest() != expected:
        raise ValueError(f"digest mismatch for {path.name}")


def tokenize(runtime, model, texts):
    runtime = runtime.resolve()
    pin(model, generate.MODEL_SHA)
    for name, expected in RUNTIME.items():
        pin(runtime / name, expected)
    if any("\x1e" in text for text in texts):
        raise ValueError("reserved batch separator in corpus")
    # Qwen maps ASCII Record Separator to ID 218. Preserve trailing LF on every passage.
    result = subprocess.run([runtime / "llama-tokenize", "--ids", "--stdin", "--offline",
                             "--no-bos", "--no-parse-special", "-m", model.resolve()],
                            env={"LD_LIBRARY_PATH": f"{runtime}:{runtime.parent}/lib"},
                            input=("\x1e".join(texts) + "\x1e").encode(), timeout=120,
                            capture_output=True, check=True)
    return split_batch(json.loads(result.stdout), len(texts))


def split_batch(ids, count):
    batches = []
    current = []
    for token in ids:
        if type(token) is not int or token < 0:
            raise ValueError("invalid token ID")
        if token == 218:
            batches.append(current)
            current = []
        else:
            current.append(token)
    if current or len(batches) != count or not all(batches):
        raise ValueError("invalid token batch framing")
    return batches


def check(doc, combined, first, second):
    n = generate.CHUNKING["overlap_tokens"]
    if min(len(first), len(second)) <= n or max(len(first), len(second)) > generate.CHUNKING["maximum_tokens"]:
        raise ValueError(f"{doc} invalid passage length")
    if first[-n:] != second[:n] or first + second[n:] != combined:
        raise ValueError(f"{doc} overlap or reconstruction mismatch")


def run(folder, runtime, model):
    files = generate.build()
    generate.verify(folder, files)
    docs = [json.loads(line) for line in files["documents.jsonl"].splitlines()]
    parts = [json.loads(line) for line in files["passages.jsonl"].splitlines()]
    tokens = tokenize(runtime, model, [item["text"] for item in docs + parts])
    lengths = {"th": [], "en": []}
    for index, doc in enumerate(docs):
        start = len(docs) + index * 2
        first, second = tokens[start:start+2]
        check(doc["document_id"], tokens[index], first, second)
        lengths[doc["language"]].extend((len(first), len(second)))
    return dict(manifest_sha256=generate.digest(files["manifest.json"]),
                checker_sha256=generate.digest(Path(__file__).read_bytes()),
                tokenizer_sha256=RUNTIME["llama-tokenize"], documents=len(docs),
                passages=len(parts), overlap_tokens=generate.CHUNKING["overlap_tokens"],
                ranges={k: [min(v), max(v)] for k, v in lengths.items()})


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for flag in ("--corpus", "--runtime", "--model"):
        parser.add_argument(flag, type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(run(args.corpus, args.runtime, args.model), sort_keys=True))
