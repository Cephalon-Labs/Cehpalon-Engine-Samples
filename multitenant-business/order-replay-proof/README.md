# Durable order replay proof

Run this correctness matrix on Linux amd64 using the local Docker context.
Use the pinned PostgreSQL 18.6 and RabbitMQ 4.4.0 fixture images, the
current locked Samples project, SDK 11.0.100, runtime 11.0.0, and clean
Engine `c71e2500e8db0d11076798affc4a0739741986ac`. PostgreSQL and
RabbitMQ use distinct owned volumes and loopback listener ports on an
isolated bridge. The fixture applies the checked-in schema as its
separate migration owner and executes the consumer under a restricted
runtime role. The controller checks the table ownership, forced row
security and exact durable rows independently.

## Recovery scenario (default)

| Phase | Required provider observations |
| --- | --- |
| Bootstrap and create | Tenant B's sentinel exists under the same order ID. A's order and unpublished outbox event appear together. |
| Publisher exits with code 76 | Publisher received a tracked confirm, the outbox remains unpublished, and the quorum queue has one ready record. |
| First broker restart and publisher retry | The same broker volume retains one ready record. The retry confirms another copy of the same event and marks the single outbox row. The queue has two ready records. |
| Worker exits with code 77 | The Worker commits before its application acknowledgement. Stock decreases from 10 to 8, the order becomes reserved at revision 1, and one inbox row appears. The broker requeues the unacknowledged delivery on client exit. |
| Second broker restart and new Worker | The retained queue presents two copies. The Worker checks the known event and reports one redelivery and one initial delivery, with no second business mutation. Both copies are manually acknowledged after the SQL transaction. |
| Third broker restart and new verifier | The queue remains empty and the exact tenant A and B ledgers match the worker-commit checkpoint. |

At every SQL checkpoint, compare all rows of the four fixture tables to
the expected snapshot, including the unchanged tenant B stock and order
and its empty outbox and inbox. Validate broker counters independently
of application receipts. Each application phase runs in a separate
managed process. The app calls `Environment.Exit` at the two intentional
checkpoints before its asynchronous disposal scope returns. Each broker
stop is graceful and preserves its volume. The proof covers
two duplicate-delivery windows in the single-node fixture. Application
crashes, TLS, multi-node failover, poison handling and broader Business
acceptance require separate evidence.

## Worker isolation scenario

Run the same proof with `--scenario worker-isolation` and a separate, fresh output directory. Both scenarios use independent containers and volumes. The first restart retains the sole confirmed event for A. A and B share an order ID and SKU.

1. A worker with a valid B login reads B's order, receives A's message and gets `access.denied` on reservation. It negatively acknowledges just this delivery with requeue enabled.
2. Another worker reads A's order with an active A login, revokes that synthetic session and tries the redelivery. The next status lookup denies the reservation. The worker requeues the delivery.
3. After **each** denial require zero reserve handler entries and zero additional store opens during dispatch. Independently check both pending orders at revision zero, stocks 10 and 20, A's unpublished outbox event, an empty inbox, one ready message and zero unacknowledged messages.
4. A fresh A login consumes the redelivered original before the publisher retries. The worker commits one effect and exits before ACK. Check A's reserved order at revision one, stock 8, one inbox row, and the still-unmarked outbox. Only then republish and mark the identical event. This ordering keeps the denied delivery distinguishable from the retry.
5. Repeat the second restart, duplicate acknowledgements, final restart and ledger verification from the recovery scenario. Require eight phases, eleven independent checkpoints and three restarts.

The login and session authority are in-process fixtures. The proof covers denial at dispatch after revocation. It does not cover external identity providers or interrupting previously admitted work.

## Live worker scenario

Run with `--scenario live-worker` and the [Keycloak prerequisites](../keycloak/README.md#run-on-linux-x64). This repeats the eight worker isolation phases and eleven independent SQL and queue checkpoints. The controller starts a disposable HTTPS issuer after the first broker restart. Two different users have independent credentials and subjects. The controller assigns each worker a tenant and subject before dispatch. The broker event carries neither credentials nor membership.

| Phase | Required live observations |
| --- | --- |
| Wrong tenant | B can inspect B. B's session is still active when the attempt to reserve A's order fails. |
| Revocation | A reads its pending order and the worker waits. The controller deletes the exact session and resumes the worker. The same JWT authenticates but introspection reports inactive before membership or reserve handler entry. |
| First commit | A new A login applies the redelivery and inspects the result before controlled exit 77. Both lookups are active. |
| Duplicates | Another A login handles two deliveries with two active lookups. Both acknowledge without another stock mutation. |

The controller checks four distinct session IDs, eight observations and more than ten seconds of remaining validity at each worker exit. The two denials must leave the reserve handler count at zero and the store open count unchanged. Tokens travel through a private pipe. Each worker receives the API credential for introspection and the fixture certificate for TLS verification. The controller retains admin access. Only synthetic tenant names, phase names and status booleans appear in the session trace.

Creation, publication and the final independent checks still use the synthetic authority. Membership is provisioned by the fixture. This scenario does not measure propagation time or interrupt work admitted before revocation. Run the six offline controller checks with `python3 -B multitenant-business/order-replay-proof/test_live_worker.py` on Linux.

## Live order API and worker

Use `--scenario live-api` to start the same issuer before creating the order. The controller starts a loopback Kestrel server with its own temporary TLS certificate, the public issuer key and the API introspection credential. It supplies A's subject from the provisioning channel. The API has no broker credential. The only supported command is an empty POST to `/tenants/A/orders` for the fixed order. A path selects a target tenant. Membership comes from a trusted fixture mapping.

| Request | Expected HTTP status | Observation |
| --- | ---: | --- |
| No bearer, malformed token or signed token for another audience | 401 | Bearer challenge, zero introspection calls |
| Body or query override | 400 | No dispatch |
| B targets A or A targets B | 403 | One active session lookup |
| A's same token after session deletion | 403 | One inactive lookup |
| Valid A session with the issuer paused | 503 | One failed lookup, no active or inactive result |
| Same A token after the issuer resumes | 201 | One handler entry and one store transaction |

The controller checks that responses have empty bodies. A private receipt reports per-request authentication, lookup, handler and store-open counts. Each of ten rejected requests must have zero handler entries and store opens. An independent SQL connection checks the unchanged bootstrap ledger each time, including the B sentinel and empty outbox. The runtime role check occurs once before readiness. Successful creation must commit A's order and its outbox row together. The API stops before publishing. The four subsequent worker logins must be distinct from each other and all four HTTP test sessions. The complete scenario has 21 checkpoints, eight phases and three broker restarts.

Run the offline receipt tests with `python3 -B multitenant-business/order-replay-proof/test_live_api.py`. Use a Linux Docker daemon that permits pausing the owned container. A missing pause capability fails this scenario. Keep both the controller and issuer local to the disposable fixture.

## Order retry after a lost creation response

Run `--scenario order-retry` with the [Keycloak prerequisites](../keycloak/README.md#run-on-linux-x64) and PostgreSQL. This scenario leaves the broker and worker off. Before accepting any requests the controller verifies the original bootstrap ledger, removes the B sentinel in the disposable database and verifies that both order and outbox tables are empty.

The retry fixture accepts `POST /tenants/A/orders` and `POST /tenants/B/orders` over loopback HTTPS. Each route has a separately provisioned Keycloak subject. The command has one fixed SKU. Its only JSON field is a positive integer `quantity`. It requires `Content-Type: application/json`, an explicit length of 1–64 bytes and a single `Idempotency-Key` equal to the fixture order ID `00000000-0000-0000-0000-000000000101`. The checked tenant and order ID form the durable key. Payload equality compares the typed quantity for the fixed SKU.

| Observation | Required result |
| --- | --- |
| A places two units | The process exits with code 78 after committing and before returning any HTTP status. The client sees a disconnect. Independent SQL shows a single order and unpublished outbox row. |
| A retries on a fresh API process | HTTP 201 with the same key and tenant-scoped order location. The private receipt confirms a replay. |
| B independently places three units with A's local key | HTTP 201 with B's location. One additional order and outbox row belong to B. |
| Identical retries for A and B | HTTP 201 with the original key and location, without a second insert. |
| A submits three units or B submits two | HTTP 409. Each conflict checks the original immutable event and matching order without mutation. |
| Missing or incorrect key, duplicate quantity or tenant override | HTTP 400 before dispatch. |
| Cross-tenant requests and a retry after session deletion | HTTP 403 after a fresh session check. Zero handler entries and zero store opens. |

All responses have empty bodies. Denials and conflicts omit the key and location. The role preflight runs once per process. The controller checks all four tables after each of 14 requests, giving 16 SQL checkpoints including setup. Both pending orders must remain at revision zero, both events unpublished, stocks 10 and 20 and the inbox empty. The controller verifies closure of both API listeners. Run the offline receipt and ledger checks with `python3 -B multitenant-business/order-replay-proof/test_order_retry.py`.

This is a sequential two-tenant creation fixture. The response-loss trigger is a dedicated process mode controlled by the test runner. Concurrent writers, arbitrary order keys, key retention, outbox pruning, pre-commit termination and post-publication retries require separate tests.

## Run locally

Use a new ignored output directory and retain failures.

```text
python3 multitenant-business/order-replay-proof/run-proof.py --dotnet /path/to/dotnet --engine-root /path/to/clean/Engine --samples-revision <full-samples-sha> --output .local/order-replay/<attempt>
python3 multitenant-business/order-replay-proof/run-proof.py --dotnet /path/to/dotnet --engine-root /path/to/clean/Engine --samples-revision <full-samples-sha> --scenario worker-isolation --output .local/order-replay/<another-attempt>
python3 -B multitenant-business/order-replay-proof/run-proof.py --dotnet /path/to/dotnet --engine-root /path/to/clean/Engine --samples-revision <full-samples-sha> --scenario live-worker --output .local/order-replay/<live-attempt>
python3 -B multitenant-business/order-replay-proof/run-proof.py --dotnet /path/to/dotnet --engine-root /path/to/clean/Engine --samples-revision <full-samples-sha> --scenario live-api --output .local/order-replay/<api-attempt>
python3 -B multitenant-business/order-replay-proof/run-proof.py --dotnet /path/to/dotnet --engine-root /path/to/clean/Engine --samples-revision <full-samples-sha> --scenario order-retry --output .local/order-replay/<retry-attempt>
```

On success, review `report.json` for publication. It includes the fixed
synthetic ledger rows and counters. Generated credentials, listener
endpoints, build logs and provider stdout/stderr stay private. At teardown the controller
verifies that the exact owned containers, volumes and bridge are absent
and loopback listeners are closed.
