"""Verify post-commit response loss and independent tenant-scoped order retries."""
from http.client import HTTPSConnection, RemoteDisconnected
import json
import ssl
import time
from urllib.parse import quote

from live_api import host, read_line, unique
from live_worker import kc, require, tenant_realm

ORDER = "00000000-0000-0000-0000-000000000101"
EVENT = "00000000-0000-0000-0000-000000000201"
SKU = "fixture-sku"


def expected_ledger(accepted):
    return {
        "stock": [["A", SKU, 10], ["B", SKU, 20]],
        "orders": [[tenant, ORDER, SKU, quantity, "pending", 0] for tenant, quantity in accepted],
        "outbox": [[tenant, EVENT, ORDER, SKU, quantity, "order.placed", 1, 0,
                    "00000000000000000000000000000101", False] for tenant, quantity in accepted],
        "inbox": [],
    }


def verify(status, key, location, body, receipt, target, expected, outcome, active):
    created = expected == 201
    require(status == expected and body == b"" and key == (ORDER if created else None) and
            location == (f"/tenants/{target}/orders/{ORDER}" if created else None), "Unexpected retry response")
    admitted = int(expected in (201, 409))
    required = {"observation": {"status": expected, "authenticated": True, "lookups": int(active is not None),
                                 "active": active, "handlers": admitted, "opens": admitted}, "outcome": outcome}
    require(json.dumps(receipt, sort_keys=True) == json.dumps(required, sort_keys=True), "Unexpected retry receipt")


def submit(server, access, target, data, expected, outcome=None, *, active=True, key=ORDER):
    process, port, context = server
    headers = {"Authorization": "Bearer " + access, "Content-Type": "application/json"}
    if key is not None:
        headers["Idempotency-Key"] = key
    connection = HTTPSConnection("127.0.0.1", port, context=context, timeout=25)
    try:
        connection.request("POST", f"/tenants/{target}/orders", body=data, headers=headers)
        if expected is None:
            try:
                connection.getresponse()
            except (RemoteDisconnected, ConnectionResetError, ssl.SSLEOFError):
                require(read_line(process.stdout, 5) == b"COMMITTED" and process.wait(timeout=10) == 78,
                        "Missing post-commit exit")
                return {"response_lost": True}
            raise RuntimeError("The client received an HTTP response before the forced exit")
        with connection.getresponse() as response:
            receipt = json.loads(read_line(process.stdout, 5), object_pairs_hook=unique)
            verify(response.status, response.getheader("Idempotency-Key"), response.getheader("Location"),
                   response.read(1), receipt, target, expected, outcome, active)
            return receipt
    finally:
        connection.close()


def run(proof, assembly, revision, ledger):
    report = proof.report["order_retry"] = {"requests": []}
    accepted = []

    def checkpoint(case):
        actual = proof.postgres_json("ledger", ledger)
        require(actual == expected_ledger(accepted), "Independent retry ledger mismatch")
        proof.report["checkpoints"][case] = {"ledger": actual}

    checkpoint("empty")
    with tenant_realm(proof.report, revision) as (api, _, credentials, subjects, secret, resource_secret):
        tokens, sessions, kids = {}, set(), set()
        for tenant, (username, password) in credentials.items():
            access = api.login(password, secret, username)["access_token"]
            header, body = kc.token_fields(access)
            require(header["alg"] == "RS256" and header["typ"] == "JWT" and body["typ"] == "Bearer" and
                    body["sub"] == subjects[tenant] and body["iss"] == api.issuer and body["aud"] == kc.AUDIENCE and
                    body["azp"] == kc.CLIENT and body["sid"] and type(body["nbf"]) is int and
                    body["nbf"] == body["iat"] < body["exp"], "Unexpected retry token profile")
            tokens[tenant] = access
            kids.add(header["kid"])
            sessions.add(body["sid"])
        require(len(sessions) == 2 and len(kids) == 1, "Unexpected retry sessions or key")
        args = (proof, assembly, api, next(iter(kids)), subjects["A"], resource_secret)

        def check(server, case, actor, target, data, status, outcome=None, **kwargs):
            report["stage"] = case
            access = tokens[actor]
            receipt = submit(server, access, target, data, status, outcome, **kwargs)
            require(kc.token_fields(access)[1]["exp"] > time.time() + 10, "Retry token near expiry")
            if status is None or outcome == "Created":
                accepted.append((target, json.loads(data)["quantity"]))
            checkpoint(case)
            report["requests"].append({"case": case, "actor": actor, "target": target, **receipt})

        two, three = b'{"quantity":2}', b'{"quantity":3}'
        report["initial"] = {}
        with host(*args, report["initial"], second=subjects["B"], lose_response=True) as first:
            check(first, "lost_after_commit", "A", "A", two, None)
        proof.report["phases"].append({"phase": "retry-api-loss", "exit": 78, "receipt": "COMMITTED"})
        report["restarted"] = {}
        with host(*args, report["restarted"], second=subjects["B"]) as server:
            check(server, "b_targets_a", "B", "A", two, 403)
            check(server, "missing_key", "A", "A", two, 400, active=None, key=None)
            check(server, "wrong_key", "A", "A", two, 400, active=None, key=EVENT)
            check(server, "duplicate_quantity", "A", "A", b'{"quantity":2,"quantity":3}', 400, active=None)
            check(server, "tenant_override", "B", "B", b'{"quantity":3,"tenant":"A"}', 400, active=None)
            check(server, "a_recovers", "A", "A", two, 201, "Replayed")
            check(server, "a_conflict", "A", "A", three, 409, "Conflict")
            check(server, "a_targets_b", "A", "B", three, 403)
            check(server, "b_creates", "B", "B", three, 201, "Created")
            check(server, "b_duplicate", "B", "B", three, 201, "Replayed")
            check(server, "b_conflict", "B", "B", two, 409, "Conflict")
            check(server, "a_duplicate", "A", "A", two, 201, "Replayed")
            api.refresh_admin()
            sid = kc.token_fields(tokens["A"])[1]["sid"]
            api.manage("/sessions/" + quote(sid, safe=""), method="DELETE")
            check(server, "revoked_retry", "A", "A", two, 403, active=False)
        proof.report["phases"].append({"phase": "retry-api", "exit": 0})
    require(accepted == [("A", 2), ("B", 3)] and len(report["requests"]) == 14 and
            len(proof.report["checkpoints"]) == 16, "Incomplete retry matrix")
    report["stage"] = "complete"
