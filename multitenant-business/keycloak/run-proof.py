"""Linux-only live Keycloak proof. Use disposable credentials and an owned, loopback HTTPS endpoint."""
import argparse
import base64
from contextlib import contextmanager
import json
import os
from pathlib import Path
import secrets
import select
import socket
import ssl
import subprocess
import tempfile
import time
from urllib import parse, request
import uuid
from zipfile import ZipFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
ENGINE = "c71e2500e8db0d11076798affc4a0739741986ac"
IMAGE = "quay.io/keycloak/keycloak@sha256:3e1ac632e743660017b1e6bb4c3ffc800fd02c82cdd0db858cd03456a98a8dfc"
CONFIG = "sha256:b55801be6ce15109868bd056dc18d62d47106bfaad7ffbd1a5d804192ec98257"
OWNER = "io.cehpalon.keycloak-proof"
CLIENT = "cehpalon-client"
AUDIENCE = "cehpalon-api"
REALM = "cehpalon"
USERNAME = "fixture"
MAPPER = "cehpalon.fixture.AccessNotBefore"


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def docker(*args, env=None, timeout=120):
    result = subprocess.run(["docker", "--context", "default", *args], env=env, capture_output=True,
                            text=True, timeout=timeout)
    require(result.returncode == 0, f"Docker {args[0]} failed")
    return result.stdout.strip()


def verify_image():
    require(docker("context", "inspect", "default", "--format", "{{.Endpoints.docker.Host}}")
            == "unix:///var/run/docker.sock", "A local Docker engine is required")
    if subprocess.run(["docker", "--context", "default", "image", "inspect", IMAGE],
                      capture_output=True).returncode != 0:
        docker("pull", "--platform", "linux/amd64", IMAGE, timeout=300)
    require(docker("image", "inspect", IMAGE, "--format", "{{.Id}} {{.Os}} {{.Architecture}}")
            == CONFIG + " linux amd64", "Unexpected Keycloak image")


def compile_mapper(work, label):
    # Compile against the server interfaces from the exact pinned image.
    source = docker("create", "--label", label, "--network", "none", IMAGE)
    libs = work / "libs"
    try:
        docker("cp", f"{source}:/opt/keycloak/lib/lib/main", str(libs))
    finally:
        docker("rm", "-v", source)
    classes = work / "classes"
    classes.mkdir()
    subprocess.run(["javac", "--release", "21", "-proc:none", "-cp", f"{libs}/*", "-d", classes,
                    HERE / "issuer/AccessNotBefore.java"], check=True, timeout=90)
    with ZipFile(work / "mapper.jar", "w") as jar:
        jar.writestr("META-INF/services/org.keycloak.protocol.ProtocolMapper", MAPPER + "\n")
        for path in classes.rglob("*.class"):
            jar.write(path, path.relative_to(classes))


def realm_config(secret, password, resource_secret):
    return {
        "realm": REALM, "enabled": True, "sslRequired": "all", "accessTokenLifespan": 300,
        "clients": [{
            "clientId": CLIENT, "enabled": True, "publicClient": False, "secret": secret,
            "directAccessGrantsEnabled": True, "standardFlowEnabled": False,
            "protocolMappers": [{
                "name": "resource-audience", "protocol": "openid-connect",
                "protocolMapper": "oidc-audience-mapper",
                "config": {"included.client.audience": AUDIENCE, "access.token.claim": "true",
                           "introspection.token.claim": "true", "id.token.claim": "true"},
            }],
        }, {
            "clientId": AUDIENCE, "enabled": True, "publicClient": False, "secret": resource_secret,
            "directAccessGrantsEnabled": False, "standardFlowEnabled": False,
        }],
        "users": [{"username": USERNAME, "firstName": "Synthetic", "lastName": "User",
                   "email": "fixture@example.invalid", "emailVerified": True, "enabled": True,
                   "credentials": [{"type": "password", "value": password, "temporary": False}]}],
    }


@contextmanager
def fixture(work, report, *, second_password=None):
    verify_image()
    run_id = uuid.uuid4().hex
    label = f"{OWNER}={run_id}"
    name = "cehpalon-oidc-" + run_id[:12]
    compile_mapper(work, label)
    cert = work / "issuer.crt"
    subprocess.run(["openssl", "req", "-newkey", "rsa:2048", "-nodes", "-x509", "-days", "1",
                    "-subj", "/CN=127.0.0.1", "-addext", "subjectAltName=IP:127.0.0.1",
                    "-keyout", work / "issuer.key", "-out", cert], check=True, capture_output=True)
    password, secret, admin, resource_secret = (secrets.token_hex(32) for _ in range(4))
    realm = f"{REALM}-realm.json"
    configuration = realm_config(secret, password, resource_secret)
    if second_password is not None:
        # Import both users together so that their role defaults and signed audience profile match.
        configuration["users"].append({
            "username": "fixture-b", "firstName": "Synthetic", "lastName": "Beta",
            "email": "fixture-b@example.invalid", "emailVerified": True, "enabled": True,
            "credentials": [{"type": "password", "value": second_password, "temporary": False}],
        })
    (work / realm).write_text(json.dumps(configuration))
    mounts = []
    for file, target in [("issuer.key", "conf/issuer.key"), ("issuer.crt", "conf/issuer.crt"),
                         (realm, f"data/import/{realm}"), ("mapper.jar", "providers/cehpalon.jar")]:
        # Owner-only temporary parent on the host, individually mounted read-only for the image UID.
        (work / file).chmod(0o644)
        mounts += ["--mount", f"type=bind,source={work / file},target=/opt/keycloak/{target},readonly"]
    network = docker("network", "create", "--label", label, name)
    cid = port = None
    try:
        cid = docker("create", "--name", name, "--label", label, "--network", network,
                     "-p", "127.0.0.1::8443", *mounts, "-e", "KC_BOOTSTRAP_ADMIN_USERNAME=fixture-admin",
                     "-e", "KC_BOOTSTRAP_ADMIN_PASSWORD", IMAGE, "start-dev", "--import-realm",
                     "--http-enabled=false", "--https-certificate-file=/opt/keycloak/conf/issuer.crt",
                     "--https-certificate-key-file=/opt/keycloak/conf/issuer.key",
                     env={**os.environ, "KC_BOOTSTRAP_ADMIN_PASSWORD": admin})
        docker("start", cid)
        host, port = docker("port", cid, "8443/tcp").split(":")
        require(host == "127.0.0.1", "Expected a loopback listener")
        api = Api(f"https://127.0.0.1:{port}", cert)
        for _ in range(90):
            try:
                discovery = api.send(f"/realms/{REALM}/.well-known/openid-configuration")
                break
            except OSError:
                require(docker("inspect", "--format", "{{.State.Running}}", cid) == "true", "Issuer stopped")
                time.sleep(1)
        else:
            raise TimeoutError("Issuer discovery unavailable")
        require(discovery["issuer"] == api.issuer and discovery["jwks_uri"] == api.issuer + "/protocol/openid-connect/certs",
                "Unexpected issuer or key endpoint")
        def refresh_admin():
            api.admin = api.send("/realms/master/protocol/openid-connect/token", form={
                "grant_type": "password", "client_id": "admin-cli", "username": "fixture-admin", "password": admin,
            })["access_token"]

        @contextmanager
        def paused():
            # Pause only this run's issuer. Leave its HTTPS endpoint and the API's cached public key intact.
            identity = json.loads(docker("container", "inspect", cid))[0]
            require(identity["Id"] == cid and identity["Config"]["Labels"][OWNER] == run_id
                    and identity["State"]["Running"] and not identity["State"]["Paused"], "Unexpected issuer state")
            try:
                docker("pause", cid)
                require(docker("inspect", "--format", "{{.State.Paused}}", cid) == "true", "Pause failed")
                yield
            finally:
                if docker("inspect", "--format", "{{.State.Paused}}", cid) == "true":
                    docker("unpause", cid)

        api.refresh_admin = refresh_admin
        api.paused = paused
        refresh_admin()
        yield api, password, secret, resource_secret
    finally:
        try:
            if cid:
                info = json.loads(docker("container", "inspect", cid))[0]
                require(info["Id"] == cid and info["Config"]["Labels"][OWNER] == run_id, "Container owner changed")
                docker("rm", "-fv", cid)
        finally:
            info = json.loads(docker("network", "inspect", network))[0]
            require(info["Id"] == network and info["Labels"][OWNER] == run_id, "Network owner changed")
            docker("network", "rm", network)
        require(not docker("ps", "-aq", "--filter", "label=" + label) and
                not docker("network", "ls", "-q", "--filter", "label=" + label), "Fixture left resources")
        if port:
            with socket.socket() as sock:
                require(sock.connect_ex(("127.0.0.1", int(port))) != 0, "Fixture listener remained open")
        report["cleanup_verified"] = True


class NoRedirect(request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        raise RuntimeError("Issuer redirect rejected")


class Api:
    def __init__(self, root, cert):
        self.root, self.cert = root, cert
        self.issuer = f"{root}/realms/{REALM}"
        self.http = request.build_opener(request.ProxyHandler({}), NoRedirect(),
                                         request.HTTPSHandler(context=ssl.create_default_context(cafile=str(cert))))

    def send(self, path, *, form=None, payload=None, method=None):
        headers, data = {}, None
        if path.startswith("/admin/"):
            headers["Authorization"] = "Bearer " + self.admin
        if form is not None:
            data = parse.urlencode(form).encode()
            headers["Content-Type"] = "application/x-www-form-urlencoded"
        if payload is not None:
            data = json.dumps(payload).encode()
            headers["Content-Type"] = "application/json"
        req = request.Request(self.root + path, data=data, headers=headers, method=method)
        with self.http.open(req, timeout=10) as response:
            body = response.read()
            return json.loads(body) if body else None

    def manage(self, suffix, **kwargs):
        return self.send(f"/admin/realms/{REALM}" + suffix, **kwargs)

    def login(self, password, secret, username=USERNAME):
        return self.send(f"/realms/{REALM}/protocol/openid-connect/token", form={
            "grant_type": "password", "client_id": CLIENT, "client_secret": secret,
            "username": username, "password": password, "scope": "openid",
        })


@contextmanager
def consumer(binary, dotnet, api, secret, subject):
    env = dict(os.environ, KC_ISSUER=api.issuer, KC_CLIENT=CLIENT, KC_SECRET=secret, KC_SUBJECT=subject,
               KC_AUDIENCE=AUDIENCE, SSL_CERT_FILE=str(api.cert))
    with subprocess.Popen([dotnet, binary], env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL, text=True) as process:
        def exchange(**command):
            process.stdin.write(json.dumps(command) + "\n")
            process.stdin.flush()
            require(select.select([process.stdout], [], [], 30)[0], "Consumer response timeout")
            reply = json.loads(process.stdout.readline())
            require(reply.get("ok") is True, "Consumer command failed")
            return reply

        try:
            yield exchange
            exchange(op="stop")
            require(process.wait(timeout=10) == 0, "Consumer failed during shutdown")
        finally:
            if process.poll() is None:
                process.kill()


def token_fields(token):
    # Only inspect the fixture's wire shape. Authorization and signature checks run in .NET.
    def unique(pairs):
        values = dict(pairs)
        require(len(values) == len(pairs), "Duplicate JSON field")
        return values
    header, body, _ = token.split(".")
    return tuple(json.loads(base64.urlsafe_b64decode(s + "=" * (-len(s) % 4)), object_pairs_hook=unique)
                 for s in (header, body))


def exercise(api, password, secret, resource_secret, dotnet, binary, report):
    users = api.manage(f"/users?username={USERNAME}&exact=true")
    clients = api.manage(f"/clients?clientId={CLIENT}")
    require(len(users) == len(clients) == 1, "Expected unique user and client")
    subject = users[0]["id"]

    def login(mapped=True):
        tokens = api.login(password, secret)
        access = tokens["access_token"]
        header, body = token_fields(access)
        require(header["alg"] == "RS256" and header["typ"] == "JWT" and body["iss"] == api.issuer
                and body["typ"] == "Bearer" and body["azp"] == CLIENT and body["aud"] == AUDIENCE
                and body["sub"] == subject and body["sid"], "Unexpected token profile")
        if mapped:
            require(type(body.get("nbf")) is int and body["iat"] == body["nbf"] < body["exp"],
                    "Issuer did not sign a numeric validity start")
        else:
            require("nbf" not in body, "Unexpected starting realm configuration")
        return access, tokens["id_token"], header["kid"], body["sid"]

    with consumer(binary, dotnet, api, resource_secret, subject) as exchange:
        def check(name, token, *, tenant="A", success=False, authenticated=True, lookups=1, active=True):
            report["stage"] = name
            result = exchange(op="call", token=token, tenant=tenant)
            expected = {"ok": True, "authenticated": authenticated, "result": "success" if success else "denied",
                        "handlers": int(success), "lookups": lookups, "active": active if lookups else None}
            require(token_fields(token)[1]["exp"] > time.time() + 10, "Unexpected token expiry")
            require(result == expected, f"Unexpected outcome for {name}")
            report["checks"].append({"name": name, **expected})

        raw, _, first, _ = login(mapped=False)
        report["stage"] = "initial key publication"
        exchange(op="publish", kids=[first])
        check("unmapped token", raw, lookups=0)
        report["stage"] = "configure client mapper"
        enable_mapper(api, clients[0]["id"])
        original, id_token, kid, _ = login()
        require(kid == first, "Unexpected initial key change")
        id_header, id_body = token_fields(id_token)
        require(id_header["kid"] == first and id_header["typ"] == "JWT" and id_body["azp"] == CLIENT
                and id_body["typ"] == "ID" and isinstance(id_body["aud"], list)
                and AUDIENCE in id_body["aud"], "Unexpected ID token profile")
        check("ID token", id_token, authenticated=False, lookups=0)
        check("tenant A", original, success=True)
        check("tenant B", original, tenant="B")
        report["stage"] = "rotate realm signer"
        api.manage("/components", payload={
            "name": "cehpalon-rotation", "parentId": api.manage("")["id"],
            "providerId": "rsa-generated", "providerType": "org.keycloak.keys.KeyProvider",
            "config": {"priority": ["999"], "enabled": ["true"], "active": ["true"],
                       "algorithm": ["RS256"], "keySize": ["2048"]},
        })
        rotated, _, second, session = login()
        require(first != second, "Issuer did not rotate keys")
        check("unpublished signer", rotated, authenticated=False, lookups=0)
        exchange(op="publish", kids=[first, second])
        check("overlap old", original, success=True)
        check("overlap new", rotated, success=True)
        exchange(op="publish", kids=[second])
        check("withdrawn signer", original, authenticated=False, lookups=0)
        check("new signer only", rotated, success=True)
        report["stage"] = "revoke session"
        api.manage("/sessions/" + parse.quote(session, safe=""), method="DELETE")
        check("revoked login", rotated, active=False)
        fresh, _, key, replacement = login()
        require(key == second and replacement != session, "New login did not establish a fresh session")
        check("fresh login", fresh, success=True)
        check("revoked login stays denied", rotated, active=False)
        check("fresh login wrong tenant", fresh, tenant="B")


def enable_mapper(api, client_id):
    api.manage(f"/clients/{client_id}/protocol-mappers/models", payload={
        "name": "access-validity-start", "protocol": "openid-connect",
        "protocolMapper": "cehpalon-access-not-before", "config": {},
    })


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--engine-root", required=True, type=Path)
    parser.add_argument("--dotnet", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    os.umask(0o077)
    out = args.output.resolve()
    private = (ROOT / ".local").resolve()
    require(out != private and out.is_relative_to(private), "Choose a new directory under Samples/.local")
    out.mkdir(parents=True, exist_ok=False)
    dotnet, engine = args.dotnet.resolve(strict=True), args.engine_root.resolve(strict=True)
    report = {"status": "failed", "stage": "preflight", "image": IMAGE, "engine": ENGINE, "checks": []}
    try:
        def revision(path):
            return subprocess.check_output(["git", "-C", path, "rev-parse", "HEAD"], text=True).strip()
        require(revision(engine) == ENGINE and not subprocess.check_output(
            ["git", "-C", engine, "status", "--porcelain"]), "Expected the clean pinned Engine")
        report["samples"] = revision(ROOT)
        report["samples_dirty"] = bool(subprocess.check_output(["git", "-C", ROOT, "status", "--porcelain"]))
        require(not report["samples_dirty"], "Expected clean Samples sources")
        report["sdk"] = subprocess.check_output([dotnet, "--version"], text=True, cwd=ROOT).strip()
        require(report["sdk"] == "11.0.100", "Unexpected SDK")
        report["stage"] = "consumer build"
        project = HERE / "consumer/Keycloak.Consumer.csproj"
        build = ["--artifacts-path", out / "artifacts", f"-p:EngineRoot={engine}"]
        with (out / "build.log").open("xb") as log:
            for step in (["restore", project, "--locked-mode", "--configfile", ROOT / "NuGet.Config"],
                         ["build", project, "-c", "Release", "--no-restore", "-warnaserror"]):
                subprocess.run([dotnet, *step, *build], cwd=ROOT, check=True, timeout=180,
                               stdout=log, stderr=subprocess.STDOUT)
        binary = out / "artifacts/bin/Keycloak.Consumer/release/Keycloak.Consumer.dll"
        report["stage"] = "issuer startup"
        with tempfile.TemporaryDirectory() as tmp:
            with fixture(Path(tmp), report) as (api, password, secret, resource_secret):
                report["stage"] = "initial login"
                exercise(api, password, secret, resource_secret, dotnet, binary, report)
        report.update(status="passed", stage="complete")
    except Exception as failure:
        # Do not serialize URLs, headers, credentials, raw tokens or provider errors.
        report["error"] = type(failure).__name__
        raise SystemExit(f"Proof failed during {report['stage']} ({type(failure).__name__})") from None
    finally:
        (out / "report.json").write_text(json.dumps(report, indent=2) + "\n")
    print(f"Passed {len(report['checks'])} dispatch cases and verified fixture cleanup")


if __name__ == "__main__":
    main()
