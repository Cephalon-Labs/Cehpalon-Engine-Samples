"""Live Keycloak controller for the isolated PostgreSQL and RabbitMQ worker scenario."""
from contextlib import contextmanager
from importlib.util import module_from_spec, spec_from_file_location
import json
import os
from pathlib import Path
import secrets
import select
import subprocess
import tempfile
import time
from urllib.parse import quote

HERE = Path(__file__).resolve().parent
spec = spec_from_file_location("replay_keycloak", HERE.parent / "keycloak/run-proof.py")
kc = module_from_spec(spec)
spec.loader.exec_module(kc)
require = kc.require
READY = b"SESSION_ACTIVE\nREVOKE_READY\n"
ACTIVE = b"SESSION_ACTIVE\n"
INACTIVE = b"SESSION_INACTIVE\n"


def read_gate(pipe, timeout):
    # A partial line must not turn a bounded wait into a blocking readline.
    deadline = time.monotonic() + timeout
    received = b""
    while received != READY:
        remaining = deadline - time.monotonic()
        require(remaining > 0 and select.select([pipe], [], [], remaining)[0], "Revocation gate timed out")
        chunk = os.read(pipe.fileno(), len(READY) - len(received))
        received += chunk
        require(chunk and READY.startswith(received), "Unexpected pending-order receipt")


def exchange(command, env, token, kid, revoke):
    payload = (json.dumps({"token": token, "kid": kid}) + "\n").encode()
    require(len(payload) <= 4096, "Unexpected fixture token size")
    with subprocess.Popen(command, env=env, cwd=kc.ROOT, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE) as child:
        try:
            if revoke:
                child.stdin.write(payload)
                child.stdin.flush()
                read_gate(child.stdout, 40)
                revoke()
                payload = b"REVOKED\n"
            stdout, stderr = child.communicate(input=payload, timeout=60)
            require(not stderr, "Worker reported a failure")
            return child.returncode, stdout
        finally:
            if child.poll() is None:
                child.kill()
                child.wait()


@contextmanager
def tenant_realm(report, revision):
    require(kc.ENGINE == revision, "Replay and Keycloak revisions differ")
    evidence = report["keycloak"] = {"image": kc.IMAGE, "observations": []}
    with tempfile.TemporaryDirectory() as tmp:
        second = secrets.token_hex(32)
        with kc.fixture(Path(tmp), evidence, second_password=second) as (api, password, secret, resource_secret):
            clients = api.manage(f"/clients?clientId={kc.CLIENT}")
            require(len(clients) == 1, "Expected one login client")
            kc.enable_mapper(api, clients[0]["id"])
            credentials = {"A": (kc.USERNAME, password), "B": ("fixture-b", second)}
            subjects = {}
            for tenant, (username, _) in credentials.items():
                users = api.manage(f"/users?username={username}&exact=true")
                require(len(users) == 1 and users[0]["username"] == username, "Unexpected user mapping")
                subjects[tenant] = users[0]["id"]
            require(subjects["A"] != subjects["B"], "Expected independent tenant logins")
            yield api, clients[0]["id"], credentials, subjects, secret, resource_secret
    require(evidence["cleanup_verified"], "Issuer cleanup missing")


@contextmanager
def issuer(report, revision, place_order=None):
    with tenant_realm(report, revision) as realm:
        api, client_id, credentials, subjects, secret, resource_secret = realm
        evidence = report["keycloak"]
        sessions = set()
        api_sessions = set()
        if place_order is not None:
            api_sessions = place_order(api, client_id, credentials, subjects, secret, resource_secret)

        def run(command, phase, environment, expected_exit, receipt):
            tenant = "B" if phase == "worker-wrong-tenant" else "A"
            username, password = credentials[tenant]
            access = api.login(password, secret, username)["access_token"]
            header, body = kc.token_fields(access)
            require(header["alg"] == "RS256" and header["typ"] == "JWT" and body["typ"] == "Bearer"
                    and body["sub"] == subjects[tenant] and body["iss"] == api.issuer
                    and body["azp"] == kc.CLIENT and body["aud"] == kc.AUDIENCE
                    and type(body["nbf"]) is int and body["nbf"] == body["iat"] < body["exp"],
                    "Unexpected worker token profile")
            sid = body["sid"]
            require(sid and sid not in sessions and sid not in api_sessions, "Expected a fresh session for this worker")
            sessions.add(sid)
            env = {k: os.environ[k] for k in ("PATH", "HOME", "DOTNET_ROOT", "LANG") if k in os.environ}
            env.update(environment, DOTNET_NOLOGO="1", DOTNET_CLI_TELEMETRY_OPTOUT="1",
                       KC_ISSUER=api.issuer, KC_CLIENT=kc.CLIENT, KC_SECRET=resource_secret,
                       KC_SUBJECT=subjects[tenant], KC_AUDIENCE=kc.AUDIENCE, SSL_CERT_FILE=str(api.cert))

            def delete_session():
                api.refresh_admin()
                api.manage("/sessions/" + quote(sid, safe=""), method="DELETE")

            revoke = phase == "worker-revoked"
            code, output = exchange(command, env, access, header["kid"], delete_session if revoke else None)
            expected = (INACTIVE if revoke else ACTIVE * 2) + (receipt + "\n").encode()
            require(body["exp"] > time.time() + 10, "Worker token expired or near expiry")
            require(code == expected_exit and output == expected, "Unexpected worker status or receipt")
            evidence["observations"].append({"phase": phase, "tenant": tenant, "active": [True, not revoke]})

        yield run
        require(len(sessions) == 4 and len(evidence["observations"]) == 4, "Incomplete live worker sequence")
