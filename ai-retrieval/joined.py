"""Local observation boundary for the tenant dispatcher, embedding client and Qdrant."""
from contextlib import contextmanager, nullcontext
import hashlib
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import math
import os
from pathlib import Path
import secrets
import socket
import subprocess
from threading import Thread

from embedding import adapter


POLICIES = Path(__file__).with_name("policies.json").resolve()
QUESTIONS = {"A": "What is the leave policy?", "B": "นโยบายการลาคืออะไร", "long": " a" * 256}
SEARCH = "/collections/policies/points/query"
EXTRA = ["overlength", "embedding-timeout", "wrong-dimension", "nonfinite", "cancel-after-embedding",
         "cancel-after-search", "foreign-final-chunk", "foreign-final-citation", "duplicate-final-id"]
# Entries specify the observable wire sequence. The three simulated transport faults never reach the wire.
SEQUENCE = ["embed-A", "search-A", "embed-B", "search-B", "embed-long", "embed-A"] + ["embed-A", "search-A"] * 4
SCORE_TOLERANCE = 1e-5


def require(condition):
    if not condition:
        raise ValueError("Unexpected joined retrieval observation")


class ScriptedClient(adapter.Client):
    """Offline substitute for llama-server. Exercise the normal rendering and response validation."""
    def __init__(self):
        super().__init__(0, "")

    def _request(self, path, payload=None):
        if path == "/tokenize":
            return {"tokens": list(payload["content"].encode("utf-8"))}
        require(path == "/v1/embeddings")
        tokens = payload["input"]
        values = hashlib.shake_256(bytes(tokens)).digest(adapter.DIMENSIONS)
        return {"model": adapter.MODEL_ALIAS, "usage": {"prompt_tokens": len(tokens)},
                "data": [{"index": 0, "embedding": [x - 127.5 for x in values]}]}


def corpus(client):
    texts = json.loads(POLICIES.read_bytes())
    require(set(texts) == {"A", "B"})
    points = []
    for tenant in ("A", "B"):
        require(len(texts[tenant]) == len(set(texts[tenant])) == 6)
        for index, text in enumerate(texts[tenant], 1):
            points.append({"id": len(points) + 1, "vector": {"policy_v1": client.embed_document(text)},
                           "payload": {"tenant": tenant, "chunk_id": index, "text": text,
                                       "citation": f"{tenant}/{index}"}})
    require(len({tuple(p["vector"]["policy_v1"]) for p in points}) == 12)
    return points


def cosine(left, right):
    return math.fsum(x * y for x, y in zip(left, right, strict=True)) / (math.hypot(*left) * math.hypot(*right))


def oracle(points, tenant, vector):
    ranked = [(cosine(vector, p["vector"]["policy_v1"]), p)
              for p in points if p["payload"]["tenant"] == tenant]
    ranked.sort(key=lambda pair: (-pair[0], pair[1]["payload"]["chunk_id"]))
    # No ambiguous ties within the returned set or at the cutoff for this fixture.
    require(len(ranked) == 6 and all(a[0] - b[0] > 2 * SCORE_TOLERANCE for a, b in zip(ranked, ranked[1:])))
    return ranked[:5]


def unique(pairs):
    result = dict(pairs)
    require(len(result) == len(pairs))
    return result


def identical(left, right):
    def canonical(value):
        return json.dumps(value, sort_keys=True, allow_nan=False)
    return canonical(left) == canonical(right)


class Observer:
    def __init__(self, client, points, forward):
        self.client, self.points, self.forward = client, points, forward
        self.wire = []
        self.rankings = []
        self.pending = None
        self.failed = False

    def handle(self, path, body):
        event = SEQUENCE[len(self.wire)]
        action, tenant = event.split("-")
        if action == "embed":
            require(path == "/v1/query" and body == {"question": QUESTIONS[tenant]})
            before = self.client.inferences
            try:
                vector = self.client.embed_query(body["question"])
            except ValueError as exc:
                require(tenant == "long" and str(exc) == "Rendered input exceeds 256 tokens"
                        and self.client.inferences == before)
                self.wire.append(event)
                return 413, {}
            require(tenant != "long" and self.client.inferences == before + 1)
            self.wire.append(event)
            # Discard the cancelled query. It must never authorize a subsequent search.
            self.pending = vector if SEQUENCE[len(self.wire)] == "search-" + tenant else None
            return 200, {"vector": vector}

        require(path == SEARCH and self.pending is not None)
        expected = {"query": self.pending, "using": "policy_v1",
                    "filter": {"must": [{"key": "tenant", "match": {"value": tenant}}]},
                    "params": {"exact": True}, "limit": 5, "with_payload": True, "with_vector": False}
        require(identical(body, expected))
        ranked = oracle(self.points, tenant, self.pending)
        self.pending = None
        result = self.forward(body)
        ids = []
        for hit, (score, point) in zip(result["points"], ranked, strict=True):
            require(type(hit["id"]) is int and hit["id"] == point["id"]
                    and identical(hit["payload"], point["payload"])
                    and abs(hit["score"] - score) <= SCORE_TOLERANCE)
            ids.append(hit["payload"]["chunk_id"])
        self.rankings.append({"tenant": tenant, "ids": ids})
        self.wire.append(event)
        return 200, {"status": "ok", "result": result}


@contextmanager
def gateway(observer, embed_key, read_key):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_POST(self):
            try:
                self.connection.settimeout(10)
                key = embed_key if self.path == "/v1/query" else read_key
                require(self.headers.get_all("api-key") == [key] and "Transfer-Encoding" not in self.headers)
                length, = self.headers.get_all("Content-Length")
                require(0 < int(length) <= 65536)
                body = json.loads(self.rfile.read(int(length)), object_pairs_hook=unique)
                status, response = observer.handle(self.path, body)
                encoded = json.dumps(response, allow_nan=False).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(encoded)))
                self.end_headers()
                self.wfile.write(encoded)
            except Exception:
                observer.failed = True
                self.close_connection = True

    class Server(HTTPServer):
        def get_request(self):
            conn, address = super().get_request()
            conn.settimeout(10)
            return conn, address

        def handle_error(self, *args):
            observer.failed = True

    with Server(("127.0.0.1", 0), Handler) as server:
        thread = Thread(target=server.serve_forever, args=(0.05,))
        thread.start()
        try:
            yield f"http://127.0.0.1:{server.server_port}"
        finally:
            server.shutdown()
            thread.join()
    with socket.socket() as probe:
        probe.settimeout(2)
        require(probe.connect_ex(("127.0.0.1", server.server_port)) != 0)


def exercise(args, out, report, dotnet, binary, url, admin, reader, seed_points, send, cases):
    report.update(mode=args.embedding, stage="embedding startup",
                  policies_sha256=hashlib.sha256(POLICIES.read_bytes()).hexdigest())
    if args.embedding == "qwen":
        report.update(model=adapter.MODEL_ALIAS, model_sha256=adapter.MODEL_SHA256,
                      server_sha256=adapter.SERVER_SHA256, dimensions=adapter.DIMENSIONS,
                      query_prefix_sha256=hashlib.sha256(adapter.QUERY_PREFIX.encode()).hexdigest())
        provider = adapter.local_server(args.model, args.archive, args.libgomp, out)
    else:
        provider = nullcontext(ScriptedClient())
    with provider as client:
        report["stage"] = "document embedding"
        points = corpus(client)
        require(client.inferences == client.tokenizations == 12)
        report["document_embeddings"] = client.inferences
        report["stage"] = "index"
        seed_points(url, admin, reader, report, points)
        observer = Observer(client, points, lambda body: send(url, reader, "POST", SEARCH, body))
        embed_key, read_key = secrets.token_hex(32), secrets.token_hex(32)
        target = out / "consumer.json"
        report["stage"] = "observed consumer requests"
        try:
            with gateway(observer, embed_key, read_key) as endpoint:
                env = {k: os.environ[k] for k in ("PATH", "HOME", "DOTNET_ROOT") if k in os.environ}
                env.update(QDRANT_URL=endpoint, QDRANT_KEY=read_key, EMBED_URL=endpoint, EMBED_KEY=embed_key,
                           EMBED_POLICIES=str(POLICIES), DOTNET_CLI_TELEMETRY_OPTOUT="1")
                subprocess.run([dotnet, binary, "--embedded", f"--output={target}"], check=True, env=env,
                               timeout=180, capture_output=True)
        finally:
            report.update(wire=observer.wire, rankings=observer.rankings,
                          query_tokenizations=client.tokenizations - 12, query_embeddings=client.inferences - 12)
        report["stage"] = "consumer report"
        require(not observer.failed and observer.wire == SEQUENCE and observer.pending is None)
        require(client.tokenizations == 20 and client.inferences == 19)
        expected = {"provider": "embedded-qdrant", "passed": cases + EXTRA, "embeddingRequests": 8,
                    "searches": 6, "simulatedRequests": 3,
                    "ids": {r["tenant"]: r["ids"] for r in observer.rankings[:2]}}
        require(identical(json.loads(target.read_bytes(), object_pairs_hook=unique), expected))
        report.update(expected)
    report["gateway_closed"] = True
