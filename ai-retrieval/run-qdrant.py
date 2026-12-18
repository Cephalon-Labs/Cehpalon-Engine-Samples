"""Exercise tenant-filtered retrieval against an owned, disposable Qdrant on Linux amd64."""
import argparse
from contextlib import contextmanager
from http.client import HTTPException
import json
import os
from pathlib import Path
import platform
import re
import secrets
import socket
import subprocess
import tempfile
import time
from urllib import error, request

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
ENGINE = "c71e2500e8db0d11076798affc4a0739741986ac"
IMAGE = "registry-1.docker.io/qdrant/qdrant@sha256:2d1b0bfd0a961275481ea09400fc98008216ae54e1b52ed7d24520d63050c644"
CONFIG = "sha256:8a80c5500151ab2b08eb5874698b81b6b8addbc53ef4fb0c47f516680cf413d2"
VERSION = "1.20.0"
OWNER = "io.cephalon.qdrant-proof"
COLLECTION = "/collections/policies"
VECTOR = "policy_v1"
CASES = ["disabled", "pre-cancelled", "scoped-top-five-A", "scoped-top-five-B",
         "foreign-route-a-to-b", "foreign-route-b-to-a", "missing-identity", "policy-revoked",
         "missing-filter", "mismatched-filter", "membership-revoked"]


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def run(*args, env=None, timeout=60):
    return subprocess.run(args, cwd=ROOT, env=env, check=True, timeout=timeout,
                          capture_output=True, text=True).stdout.strip()


def docker(*args, **kwargs):
    return run("docker", "--context", "default", *args, **kwargs)


def clean_revision(path):
    require(not run("git", "-C", path, "status", "--porcelain"), "Expected a clean checkout")
    return run("git", "-C", path, "rev-parse", "HEAD")


def build(engine, dotnet, artifacts):
    project = HERE / "TenantRetrieval.Fixture.csproj"
    options = ["--artifacts-path", artifacts, f"-p:EngineRoot={engine}"]
    run(dotnet, "restore", project, "--locked-mode", "--configfile", ROOT / "NuGet.Config", *options, timeout=180)
    run(dotnet, "build", project, "-c", "Release", "--no-restore", "-warnaserror", *options, timeout=180)
    return artifacts / "bin/TenantRetrieval.Fixture/release/TenantRetrieval.Fixture.dll"


def check_docker():
    require(docker("context", "inspect", "default", "--format", "{{.Endpoints.docker.Host}}")
            == "unix:///var/run/docker.sock", "Expected local default Docker socket")
    require(docker("info", "--format", "{{.OSType}} {{.Architecture}}") == "linux x86_64",
            "Expected a Linux amd64 Docker daemon")
    try:
        docker("image", "inspect", IMAGE, "--format", "{{.Id}}")
    except subprocess.CalledProcessError:
        docker("pull", "--platform", "linux/amd64", IMAGE, timeout=300)
    require(docker("image", "inspect", IMAGE, "--format", "{{.Id}} {{.Os}} {{.Architecture}}")
            == CONFIG + " linux amd64", "Unexpected Qdrant image")


def remove_owned(kind, label, identifier):
    # Find a late-created resource even when the Docker client timed out before returning its ID.
    args = [kind, "ls", "--quiet", "--no-trunc", "--filter", "label=" + label]
    if kind == "container":
        args.append("--all")
    found = docker(*args).splitlines()
    require(len(found) <= 1 and (not identifier or found in ([], [identifier])), "Ambiguous fixture ownership")
    for resource in found:
        require(re.fullmatch("[a-f0-9]{64}", resource), "Expected full resource ID")
        docker(kind, "rm", *(["-fv"] if kind == "container" else []), resource)
    require(not docker(*args), "Fixture resource remains")


@contextmanager
def fixture(report):
    name = "cephalon-qdrant-" + secrets.token_hex(12)
    label = f"{OWNER}={name}"
    admin, reader = secrets.token_hex(32), secrets.token_hex(32)
    network = cid = port = None
    try:
        network = docker("network", "create", "--label", label, name)
        cid = docker("create", "--platform", "linux/amd64", "--name", name, "--label", label,
                     "--network", network, "--publish", "127.0.0.1::6333", "--log-driver", "none",
                     "--env", "QDRANT__TELEMETRY_DISABLED=true", "--env", "QDRANT__SERVICE__API_KEY",
                     "--env", "QDRANT__SERVICE__READ_ONLY_API_KEY", IMAGE,
                     env=dict(os.environ, QDRANT__SERVICE__API_KEY=admin, QDRANT__SERVICE__READ_ONLY_API_KEY=reader))
        require(docker("inspect", "--format", "{{.Image}}", cid) == CONFIG, "Unexpected container image")
        docker("start", cid)
        binding = re.fullmatch(r"6333/tcp -> 127\.0\.0\.1:([0-9]+)", docker("port", cid))
        require(binding, "Expected one loopback binding")
        port = int(binding[1])
        url = f"http://127.0.0.1:{port}"
        for _ in range(60):
            try:
                info = send(url, admin, "GET", "/")
                break
            except (OSError, HTTPException):
                require(docker("inspect", "--format", "{{.State.Running}}", cid) == "true", "Qdrant stopped")
                time.sleep(0.5)
        else:
            raise TimeoutError("Qdrant did not become ready")
        require(info["version"] == VERSION, "Unexpected server version")
        report["version"] = VERSION
        yield url, admin, reader
    finally:
        try:
            remove_owned("container", label, cid)
        finally:
            remove_owned("network", label, network)
        if port:
            with socket.socket() as sock:
                sock.settimeout(2)
                require(sock.connect_ex(("127.0.0.1", port)) != 0, "Listener remains")
        report["cleanup_verified"] = True


class NoRedirect(request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        raise RuntimeError("Qdrant redirect rejected")


def send(url, key, method, path, payload=None, *, denied=False):
    headers = {"Content-Type": "application/json"}
    if key:
        headers["api-key"] = key
    body = json.dumps(payload).encode() if payload is not None else None
    message = request.Request(url + path, data=body, headers=headers, method=method)
    http = request.build_opener(request.ProxyHandler({}), NoRedirect())
    try:
        with http.open(message, timeout=5) as response:
            require(not denied, "Unexpected permission")
            value = json.loads(response.read(65536))
            if path == "/":
                return value
            require(value["status"] == "ok", "Qdrant operation failed")
            return value["result"]
    except error.HTTPError as failure:
        failure.close()
        if not denied or failure.code not in (401, 403):
            raise


def vector(second):
    return [1.0, second] + [0.0] * 1022


def corpus():
    for tenant in ("A", "B"):
        for chunk in range(1, 7):
            # B6 ranks between the five tied B leaders and every A chunk.
            second = max(1, 6 - chunk) if tenant == "A" else (0.25 if chunk == 6 else 0)
            yield {"id": chunk if tenant == "A" else chunk + 6,
                   "vector": {VECTOR: vector(second)},
                   "payload": {"tenant": tenant, "chunk_id": chunk, "text": f"policy-{tenant}-{chunk}",
                               "citation": f"{tenant}/{chunk}"}}


def seed_points(url, admin, reader, report, points):
    send(url, admin, "PUT", COLLECTION,
         {"vectors": {VECTOR: {"size": 1024, "distance": "Cosine"}}, "shard_number": 1})
    send(url, admin, "PUT", COLLECTION + "/index?wait=true",
         {"field_name": "tenant", "field_schema": {"type": "keyword", "is_tenant": True}})
    write = COLLECTION + "/points?wait=true"
    send(url, admin, "PUT", write, {"points": points})
    send(url, None, "GET", COLLECTION, denied=True)
    send(url, reader, "PUT", write, {"points": points[:1]}, denied=True)
    info = send(url, reader, "GET", COLLECTION)
    report["read_only_verified"] = True
    index = info["payload_schema"]["tenant"]
    config = info["config"]["params"]["vectors"][VECTOR]
    require(index["data_type"] == "keyword" and index["params"]["is_tenant"] is True
            and config["size"] == 1024 and config["distance"] == "Cosine", "Unexpected collection schema")
    report["tenant_index"] = True


def seed(url, admin, reader, report):
    points = list(corpus())
    seed_points(url, admin, reader, report, points)
    # Independent setup control. No unfiltered query is exposed to the application.
    result = send(url, admin, "POST", COLLECTION + "/points/query",
                  {"query": vector(0), "using": VECTOR, "limit": 12, "with_payload": True, "params": {"exact": True}})
    hits = result["points"]
    require(len(hits) == 12 and {hit["id"]: hit["payload"] for hit in hits} ==
            {point["id"]: point["payload"] for point in points}, "Unexpected corpus")
    require({hit["id"] for hit in hits[:5]} == set(range(7, 12)) and hits[5]["id"] == 12
            and hits[4]["score"] > hits[5]["score"] > hits[6]["score"], "Unfiltered control failed")
    report["unfiltered_top_five"] = ["B"] * 5


def exercise(dotnet, binary, url, reader, report):
    with tempfile.TemporaryDirectory() as tmp:
        result = Path(tmp) / "consumer.json"
        env = {key: os.environ[key] for key in ("PATH", "HOME", "DOTNET_ROOT") if key in os.environ}
        env.update(QDRANT_URL=url, QDRANT_KEY=reader, DOTNET_CLI_TELEMETRY_OPTOUT="1")
        run(dotnet, binary, "--qdrant", f"--output={result}", env=env)
        checks = json.loads(result.read_text(encoding="utf-8"))
        expected = {"provider": "qdrant", "passed": CASES, "providerCalls": 2}
        require(checks == expected, "Unexpected consumer results")
        report.update(expected)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dotnet", required=True, type=Path)
    parser.add_argument("--engine-root", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--embedding", choices=("scripted", "qwen"))
    for name in ("model", "archive", "libgomp"):
        parser.add_argument("--" + name, type=Path)
    args = parser.parse_args()
    artifacts = [args.model, args.archive, args.libgomp]
    if (args.embedding == "qwen" and not all(artifacts)) or (args.embedding != "qwen" and any(artifacts)):
        parser.error("Only --embedding qwen requires --model, --archive and --libgomp together.")
    os.umask(0o077)
    out = args.output.resolve()
    private = (ROOT / ".local").resolve()
    require(private.parent == ROOT and out != private and out.is_relative_to(private),
            "Choose a new directory under Samples/.local")
    out.mkdir(parents=True, exist_ok=False)
    report = {"status": "failed", "stage": "preflight", "engine": ENGINE, "image": IMAGE,
              "config_digest": CONFIG, "cleanup_verified": False}
    try:
        dotnet = args.dotnet.resolve(strict=True)
        engine = args.engine_root.resolve(strict=True)
        require(platform.system() == "Linux" and platform.machine() == "x86_64", "Expected Linux amd64")
        require(clean_revision(engine) == ENGINE, "Unexpected Engine revision")
        report.update(samples=clean_revision(ROOT), samples_dirty=False)
        require(run(dotnet, "--version") == "11.0.100", "Unexpected SDK")
        report["sdk"] = "11.0.100"
        report["stage"] = "build"
        binary = build(engine, dotnet, out / "artifacts")
        report["stage"] = "docker"
        check_docker()
        report["stage"] = "startup"
        with fixture(report) as (url, admin, reader):
            report["stage"] = "seed"
            if args.embedding:
                import joined
                joined.exercise(args, out, report, dotnet, binary, url, admin, reader,
                                seed_points, send, CASES)
            else:
                seed(url, admin, reader, report)
                report["stage"] = "consumer"
                exercise(dotnet, binary, url, reader, report)
            report["stage"] = "cleanup"
        report["stage"] = "source verification"
        require(clean_revision(ROOT) == report["samples"] and clean_revision(engine) == ENGINE,
                "Source changed during execution")
        report.update(status="passed", stage="complete")
    except Exception as failure:
        # Keep credentials, listener details and arbitrary provider output out of CI and public evidence.
        report["error"] = type(failure).__name__
        raise SystemExit(f"Proof failed during {report['stage']} ({report['error']})") from None
    finally:
        (out / "report.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(f"Passed {len(report['passed'])} Qdrant controls and verified cleanup")


if __name__ == "__main__":
    main()
