"""Exercise a real TLS order endpoint before the worker replay starts."""
from contextlib import contextmanager
from http.client import HTTPSConnection
import json
import os
from pathlib import Path
import re
import select
import socket
import ssl
import subprocess
import tempfile
import time
from urllib.parse import quote

from live_worker import kc, require

DENIALS = 10
WRONG = "other-fixture-resource"


def read_line(pipe, seconds):
    deadline = time.monotonic() + seconds
    line = bytearray()
    while len(line) < 512:
        remaining = deadline - time.monotonic()
        require(remaining > 0 and select.select([pipe], [], [], remaining)[0], "API receipt timeout")
        value = os.read(pipe.fileno(), 1)
        require(value, "Missing API receipt")
        if value == b"\n":
            return bytes(line)
        line.extend(value)
    raise RuntimeError("Oversized API receipt")


def other_audience(api, client_id, login):
    # Keep the same signing key, subject and authorized party. Change only the audience mapping.
    path = f"/clients/{client_id}/protocol-mappers/models"
    mapper, = [m for m in api.manage(path) if m["name"] == "resource-audience"]
    target = path + "/" + mapper["id"]
    config = dict(mapper["config"])
    require(config.pop("included.client.audience") == kc.AUDIENCE, "Unexpected starting audience")
    config["included.custom.audience"] = WRONG
    try:
        api.manage(target, method="PUT", payload={**mapper, "config": config})
        return login("A", WRONG)
    finally:
        api.manage(target, method="PUT", payload=mapper)


@contextmanager
def host(proof, assembly, api, kid, subject, resource_secret, report, *, second=None, lose_response=False):
    with tempfile.TemporaryDirectory() as folder:
        cert, key = Path(folder) / "orders.crt", Path(folder) / "orders.key"
        # Use a distinct self-signed subject so OpenSSL never selects the issuer fixture as our parent.
        subprocess.run(["openssl", "req", "-newkey", "rsa:2048", "-nodes", "-x509", "-days", "1",
                        "-subj", "/CN=order-api", "-addext", "subjectAltName=IP:127.0.0.1",
                        "-keyout", key, "-out", cert], check=True, capture_output=True, timeout=30)
        env = {k: os.environ[k] for k in ("PATH", "HOME", "DOTNET_ROOT", "LANG") if k in os.environ}
        env.update(DOTNET_NOLOGO="1", DOTNET_CLI_TELEMETRY_OPTOUT="1", KC_KID=kid, KC_ISSUER=api.issuer,
                   KC_CLIENT=kc.CLIENT, KC_AUDIENCE=kc.AUDIENCE, KC_SUBJECT=subject, KC_SECRET=resource_secret,
                   SSL_CERT_FILE=str(api.cert), ORDER_API_KEY=str(key), ORDER_API_CERT=str(cert),
                   CEPHALON_ORDER_REPLAY_POSTGRES=proof.postgres_connection())
        phase = "live-api"
        if second is not None:
            env.update(KC_SECOND_SUBJECT=second)
            phase = "retry-api-loss" if lose_response else "retry-api"
        command = [proof.dotnet, "exec", "--roll-forward", "Disable", assembly, phase]
        with subprocess.Popen(command, cwd=kc.ROOT, env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE) as process:
            try:
                ready = re.fullmatch(rb"READY ([1-9][0-9]{0,4})", read_line(process.stdout, 40))
                require(ready and int(ready[1]) <= 65535, "Invalid API listener")
                port = int(ready[1])
                yield process, port, ssl.create_default_context(cafile=str(cert))
                out, err = process.communicate(None if lose_response else b"STOP\n", timeout=20)
                require(process.returncode == (78 if lose_response else 0) and not out and not err,
                        "Unexpected API process output")
            finally:
                if process.poll() is None:
                    process.kill()
                    process.wait()
        with socket.socket() as probe:
            probe.settimeout(2)
            require(probe.connect_ex(("127.0.0.1", port)) != 0, "API listener remains")
        report["listener_closed"] = True


def verify_response(status, body, challenge, receipt, expected, active):
    authenticated = expected in (201, 403, 503)
    success = int(expected == 201)
    required = {"status": expected, "authenticated": authenticated, "lookups": int(authenticated),
                "active": active, "opens": success, "handlers": success}
    require(status == expected and not body and challenge == ("Bearer" if expected == 401 else None),
            "Unexpected HTTP response")
    # Match JSON types as well as values, including null for no observation.
    require(json.dumps(receipt, sort_keys=True) == json.dumps(required, sort_keys=True), "Wrong API observation")


def unique(pairs):
    result = dict(pairs)
    require(len(result) == len(pairs), "Duplicate receipt field")
    return result


def placement(proof, assembly):
    def run(api, client_id, credentials, subjects, secret, resource_secret):
        report = proof.report["order_api"] = {"requests": []}
        sessions, signers = set(), set()

        def login(tenant, audience=kc.AUDIENCE):
            username, password = credentials[tenant]
            token = api.login(password, secret, username)["access_token"]
            header, body = kc.token_fields(token)
            require(header["alg"] == "RS256" and header["typ"] == "JWT" and body["typ"] == "Bearer"
                    and body["iss"] == api.issuer and body["azp"] == kc.CLIENT and body["aud"] == audience
                    and body["sub"] == subjects[tenant] and type(body["nbf"]) is int
                    and body["nbf"] == body["iat"] < body["exp"] and body["sid"] not in sessions,
                    "Unexpected API login")
            sessions.add(body["sid"])
            signers.add(header["kid"])
            return token

        wrong = other_audience(api, client_id, login)
        beta, revoked, alpha = login("B"), login("A"), login("A")
        require(len(signers) == 1 and len(sessions) == 4, "Unexpected session or signing key reuse")
        with host(proof, assembly, api, next(iter(signers)), subjects["A"], resource_secret, report) as server:
            process, port, context = server

            def check(name, bearer, status, active=None, *, target="A", data=b"", query=""):
                report["stage"] = name
                headers = {"Authorization": "Bearer " + bearer} if bearer else {}
                connection = HTTPSConnection("127.0.0.1", port, context=context, timeout=25)
                try:
                    connection.request("POST", f"/tenants/{target}/orders{query}", body=data, headers=headers)
                    with connection.getresponse() as response:
                        receipt = json.loads(read_line(process.stdout, 5), object_pairs_hook=unique)
                        verify_response(response.status, response.read(1), response.getheader("WWW-Authenticate"),
                                        receipt, status, active)
                finally:
                    connection.close()
                if bearer and bearer != "invalid":
                    require(kc.token_fields(bearer)[1]["exp"] > time.time() + 10, "Unexpected API token expiry")
                report["requests"].append({"case": name, **receipt})
                if status != 201:
                    proof.checkpoint("api_" + name, created=False)

            check("anonymous", None, 401)
            check("malformed", "invalid", 401)
            check("wrong_audience", wrong, 401)
            check("body_override", alpha, 400, data=b'{"tenant":"B"}')
            check("query_override", alpha, 400, query="?tenant=B")
            check("wrong_subject", beta, 403, True)
            check("wrong_route", revoked, 403, True, target="B")
            sid = kc.token_fields(revoked)[1]["sid"]
            api.manage("/sessions/" + quote(sid, safe=""), method="DELETE")
            check("revoked", revoked, 403, False)
            check("before_outage", alpha, 403, True, target="B")
            with api.paused():
                check("introspection_unavailable", alpha, 503)
            check("recovered", alpha, 201, True)
        require(len(report["requests"]) == DENIALS + 1, "Incomplete API matrix")
        report["stage"] = "complete"
        return sessions

    return run
