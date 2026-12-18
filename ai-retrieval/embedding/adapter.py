"""Local Qwen3 embedding and tokenizer adapter for the pinned Linux x64 proof."""

import hashlib
import http.client
import json
import math
from pathlib import Path
import secrets
import shutil
import socket
import subprocess
import tarfile
import tempfile
import time
from contextlib import contextmanager


# Docs internal/evidence/w0/artifacts, model-artifacts and llama-cpp runtime inspection.
MODEL_SHA256 = "06507c7b42688469c4e7298b0a1e16deff06caf291cf0a5b278c308249c3e439"
ARCHIVE_SHA256 = "cf07c1c112d709bd67e522017471de57ed0ec8bea031d732c5422351c07f65ac"
LIBGOMP_SHA256 = "d46f9225c1883039e8a6853e6d96ca1af11d034ce186a090952e4a7c8a7c2fdc"
SERVER_SHA256 = "3f2b53013c2eb596c8aca87e4740240a41f95bcebf72e61084d6d5ba0db761cc"
MODEL_ALIAS = "qwen3-embedding-0.6b-q8_0"
DIMENSIONS = 1024
TOKEN_LIMIT = 256
QUERY_PREFIX = "Instruct: Given a question, retrieve relevant tenant policy passages.\nQuery: "
HOST = "127.0.0.1"


def _check_text(text):
    if not isinstance(text, str) or not text.strip() or len(text.encode("utf-8")) > 16384:
        raise ValueError("Expected nonblank text within 16384 UTF-8 bytes")


def _check_tokens(tokens):
    if (not isinstance(tokens, list) or not 1 <= len(tokens) <= 16384
            or any(type(t) is not int or t < 0 for t in tokens)):
        raise ValueError("Invalid token sequence")


def _vector(result, count):
    if (not isinstance(result, dict) or result.get("model") != MODEL_ALIAS
            or result.get("truncated", False) is not False):
        raise ValueError("Invalid or truncated embedding response")
    data = result.get("data")
    usage = result.get("usage")
    if (not isinstance(usage, dict) or type(usage.get("prompt_tokens")) is not int
            or usage["prompt_tokens"] != count):
        raise ValueError("Prompt token count mismatch")
    if (not isinstance(data, list) or len(data) != 1 or not isinstance(data[0], dict)
            or type(data[0].get("index")) is not int or data[0]["index"] != 0
            or data[0].get("truncated", False) is not False):
        raise ValueError("Expected one complete embedding")
    values = data[0].get("embedding")
    if (not isinstance(values, list) or len(values) != DIMENSIONS
            or any(type(x) not in (float, int) or not math.isfinite(x) for x in values)):
        raise ValueError("Invalid embedding dimensions or values")
    length = math.hypot(*values)
    if not math.isfinite(length) or length == 0:
        raise ValueError("Invalid embedding norm")
    return [x / length for x in values]


class Client:
    """One request per input. The server owns both tokenization and inference."""

    def __init__(self, port, key):
        self._port = port
        self._key = key
        self.tokenizations = 0
        self.inferences = 0

    def _request(self, path, payload=None):
        conn = http.client.HTTPConnection(HOST, self._port, timeout=30)
        try:
            headers = {"Content-Type": "application/json", "Authorization": f"Bearer {self._key}"}
            if payload is None:
                conn.request("GET", path, headers=headers)
            else:
                conn.request("POST", path, json.dumps(payload), headers=headers)
            response = conn.getresponse()
            if response.status != 200:
                raise RuntimeError(f"{path} returned HTTP {response.status}")
            body = response.read(1024 * 1024 + 1)
            if len(body) > 1024 * 1024:
                raise ValueError("Response exceeds byte limit")
            return json.loads(body)
        finally:
            conn.close()

    def tokenize(self, text):
        _check_text(text)
        self.tokenizations += 1
        result = self._request("/tokenize", {
            "content": text, "add_special": False, "parse_special": False,
        })
        tokens = result.get("tokens") if isinstance(result, dict) else None
        _check_tokens(tokens)
        return tokens

    def detokenize(self, token_ids):
        tokens = list(token_ids)
        _check_tokens(tokens)
        result = self._request("/detokenize", {"tokens": tokens})
        text = result.get("content") if isinstance(result, dict) else None
        if not isinstance(text, str):
            raise ValueError("Invalid detokenized text")
        return text

    def embed_document(self, text):
        return self._embed(text)

    def embed_query(self, text):
        _check_text(text)
        return self._embed(QUERY_PREFIX + text)

    def _embed(self, rendered):
        tokens = self.tokenize(rendered)
        if len(tokens) > TOKEN_LIMIT:
            raise ValueError("Rendered input exceeds 256 tokens")
        self.inferences += 1
        result = self._request("/v1/embeddings", {
            "model": MODEL_ALIAS, "input": tokens, "encoding_format": "float", "truncate": False,
        })
        return _vector(result, len(tokens))


def _verify(path, expected):
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for block in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(block)
    if digest.hexdigest() != expected:
        raise ValueError(f"SHA-256 mismatch for {path.name}")


def _prepare(directory, archive, libgomp):
    # Only unpack the server and local shared libraries from the verified build.
    _verify(archive, ARCHIVE_SHA256)
    with tarfile.open(archive, "r:gz") as bundle:
        for item in bundle:
            name = Path(item.name).name
            if name != "llama-server" and not (
                    name.startswith("lib") and ".so" in name and "rpc" not in name):
                continue
            target = directory / name
            if item.issym() and Path(item.linkname).name == item.linkname:
                target.symlink_to(item.linkname)
            elif item.isfile():
                with bundle.extractfile(item) as reader, target.open("xb") as writer:
                    shutil.copyfileobj(reader, writer)
    server = directory / "llama-server"
    _verify(server, SERVER_SHA256)
    server.chmod(0o700)
    dependency = directory / "libgomp.so.1"
    shutil.copyfile(libgomp, dependency)
    _verify(dependency, LIBGOMP_SHA256)
    return server


def _ready(process, client):
    deadline = time.monotonic() + 60
    while process.poll() is None:
        try:
            if client._request("/health").get("status") == "ok":
                return
        except (OSError, http.client.HTTPException, RuntimeError):
            pass
        if time.monotonic() >= deadline:
            raise TimeoutError("Local embedding server did not become ready")
        time.sleep(0.05)
    raise RuntimeError(f"Local embedding server exited during startup ({process.returncode})")


@contextmanager
def local_server(model, archive, libgomp, work):
    """Start a private pinned loopback server under an existing scratch directory."""
    model = Path(model).resolve()
    _verify(model, MODEL_SHA256)
    with tempfile.TemporaryDirectory(dir=Path(work).resolve()) as scratch:
        directory = Path(scratch)
        server = _prepare(directory, Path(archive), Path(libgomp))
        key = secrets.token_hex(32)
        key_file = directory / "api-key"
        key_file.write_text(key + "\n", encoding="ascii")
        with socket.socket() as reservation:
            reservation.bind((HOST, 0))
            port = reservation.getsockname()[1]
        process = subprocess.Popen([
            server, "--model", model, "--alias", MODEL_ALIAS, "--offline", "--no-webui",
            "--host", HOST, "--port", str(port), "--api-key-file", key_file,
            "--embedding", "--pooling", "last", "--embd-normalize", "2",
            "--device", "none", "--threads", "2", "--threads-batch", "2", "--parallel", "1",
            "--ctx-size", "512", "--batch-size", "512", "--ubatch-size", "512", "--no-warmup",
        ], env={"LD_LIBRARY_PATH": scratch, "HOME": scratch, "OMP_NUM_THREADS": "2"},
            cwd=scratch, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            client = Client(port, key)
            _ready(process, client)
            yield client
        finally:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()
