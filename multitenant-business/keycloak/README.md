# Keycloak access token and session proof

This Linux fixture uses Keycloak 26.8.1 and the Engine JWT bearer, rotating key ring, session and tenant dispatch APIs. A disposable realm has one user, a login client (`cehpalon-client`) and a confidential API (`cehpalon-api`). The login client's secret stays with the controller. The consumer authenticates to the introspection endpoint as the API named by the signed audience. The returned client ID must identify the login client.

## Run on Linux x64

Use clean checkouts of Samples and [Engine at c71e250](https://github.com/Cephalon-Labs/Cehpalon-Engine/tree/c71e2500e8db0d11076798affc4a0739741986ac). Use the .NET 11.0.100 SDK, JDK 21, Python 3.11+, OpenSSL and local Docker with its default Unix socket. The controller checks the image and platform digests and restores the consumer in locked mode. From the Samples root, run

```bash
python3 -B multitenant-business/keycloak/run-proof.py \
  --engine-root ../Cehpalon-Engine --dotnet "$(command -v dotnet)" \
  --output ".local/keycloak/$(date +%s)"
```

Choose a new directory for each run. Inspect `report.json` for 13 outcomes, the source revisions and verified cleanup. The [workflow](../../.github/workflows/keycloak-and-retrieval.yml) publishes only this report for the Keycloak job. Keep build logs, keys, realm files and tokens private. After an interrupted run, identify the owned container and network by matching the unique `io.cehpalon.keycloak-proof` label before removing them.

## What the proof distinguishes

1. The default signed access token authenticates but lacks `nbf`. Engine denies it before introspection or handler entry. The [client mapper](issuer/AccessNotBefore.java) uses the [Keycloak provider mechanism](https://www.keycloak.org/docs/latest/server_development/index.html#_providers) to set a numeric validity start before signing. It preserves any later bound and rejects an empty interval. The controller compiles it against jars from the pinned image.
2. The fixture deliberately includes the API audience on an ID token to exercise the access-token type check. Each protected request gets a fresh ASP.NET Core authentication scope. A valid access token still needs an active session and tenant membership. Only A may read the shared order ID.
3. The controller rotates the realm signer and explicitly publishes public RSA keys from the trusted JWKS endpoint. The new token fails before publication, both work during overlap, then only the new signer works. Withdrawal is local to the consumer key ring.
4. The controller deletes the new session and repeats the call with the same unexpired token. Introspection must return inactive twice, including after a fresh login. An active response with inconsistent issuer, subject, session, client, audience or expiry fails the fixture. A denial must have zero handler entries.

The disposable server uses development mode with loopback HTTPS, temporary trust and a synthetic direct grant. These settings are only for this proof. The consumer uses a local command pipe and an in-memory order handler. Automatic JWKS refresh, browser login, outage recovery, distributed revocation timing, durable business effects and production readiness remain outside this M0 result.
