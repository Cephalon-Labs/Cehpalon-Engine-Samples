# Optional PostgreSQL audit transaction/outbox consumer

## Paired resource-history measurement

For the bounded WSL experiment, build two copies of this consumer in Release
with SDK 11.0.100 and point `EngineRoot` at the clean revisions under comparison.
Both binaries must come from the same consumer source and use the locked Npgsql
version. Run the controller under Linux or WSL with a fresh output directory,
a dedicated PostgreSQL 18.7 fixture, and a mode-0600 connection file with
`Pooling=false`. The seed command creates a new owned schema and does not
reuse an existing benchmark corpus.

```sh
python3 tools/measure_audit_history_https.py \
  --dotnet /path/to/dotnet \
  --before /path/to/before/PostgresAuditOutbox.Consumer.dll \
  --after /path/to/after/PostgresAuditOutbox.Consumer.dll \
  --connection-file /private/fixture.conn \
  --schema "ao_$(python3 -c 'import uuid; print(uuid.uuid4().hex)')" \
  --output .local/audit-history-https/example
```

Use `--preflight` with a separate schema and output before the full measurement.
To compare the optional Engine read deadline, pass the same binary in both
arguments and add `--compare-read-deadline`. The before arm uses `null` and
the after arm uses two seconds. The preflight observes actual PostgreSQL lock
waits for timeout, caller cancellation and successful reuse controls.

Set `ReportReadTimeout = true` on `AuditReceiptTransportOptions` together with a
positive `ReadTimeout` to return `audit.read_timeout` for this reader's own
deadline. HTTP uses 504 with a fixed public message. GraphQL reports a field
error with the same code. This choice is off by default. Provider faults keep
the generic error response, and the implementation continues to await owned
provider work and honor caller cancellation.

Set `CollectReadStatistics = true` on `AuditReceiptTransportOptions` to share
one in-process collector across the selected receipt lookup and resource
history readers. Read the four cumulative counts from `host.ReadStatistics`.
This option is independent of timeout reporting and defaults to false. A
cross-tenant request denied before reading does not affect the counts. The
sample does not expose the counts through either transport. Run
`--measure-audit-history verify-read-statistics <private-connection-file> <owned-schema>`
against a separately seeded fixture to check counters and PostgreSQL cleanup.

The controller and servers are separate processes. Raw rows contain timing,
counts and response digests. Server stderr can contain fixture details and
stays local. Allocation covers the server's managed process, while latency
covers a warm TLS request through receipt of the complete response. See the
[measurement protocol](https://github.com/Cephalon-Labs/Cehpalon-Engine-Docs/blob/main/internal/validation/audit-history-https-allocation.md).

F5 without arguments displays provider setup guidance and exits successfully without opening a database. This is not a PostgreSQL conformance pass. To run provider checks, explicitly supply `--connection-file=<private-file> --schema=<owned-schema> --output=<new-report.json>`. Missing/duplicate options or unreadable files return actionable exit2 before provider setup.

Experimental local proof using existing Core/Composition, generated HTTP/GraphQL gateways and a separately generated protected relay gateway. The project alone references pinned Npgsql10.0.3; the prior security-api consumer and its651-case corpus keep their package graph and default behavior. Select the trusted `IEntityTrailIntegration` sample hook to activate this provider against the same immutable tenant registry before credentials/listener creation. Provider/history handler factories stay lazy. The hook is sample integration, not a new engine authorization shortcut.

Each project chooses Disabled/MetadataOnly/ChangedFields/BeforeAfterSnapshots and separately chooses whether to activate/invoke its relay. Enabled updates use one physical Npgsql connection/transaction for the domain change and frozen redacted outbox record. The callback receives only a tenant-bound domain session, not commit/rollback methods. Session methods reject foreign tenants and use-after-disposal. This bounded sample supports entity.update; unsupported create/delete routes reject before SQL acquisition. Disabled auditing still performs ordinary business SQL work while outbox provider activation/staging/relay work stays off. All modules off has no provider factory, connection, handler or listener work.

A successful business response means domain plus outbox committed, not that final audit history is delivered. The explicitly invoked relay resolves its dedicated service identity/membership/policy freshly; ordinary write/history permission and disposed writer contexts do not grant relay rights. Claims use SKIP LOCKED and tenant/receipt/lease/expiry fences. Identical frozen payload replay is idempotent in the final sink; a conflicting payload for the same tenant/receipt fails. A failure after sink append but before acknowledgement can replay; this is at-least-once delivery with sink deduplication, not distributed exactly-once. Pending rows remain for later authorized processing; no background worker, automatic retry, renewal, drop or retention policy is installed.

Final-sink history reads use the existing checked `TenantChangeAuditHistoryReader`, distinct field-history permission and current project projection. Queued records do not appear before relay. Capture policy is frozen in the outbox; tightening read policy can hide captured values, while richer read modes cannot recreate missing/redacted data. Physical outbox and sink payloads are explicitly checked for redacted source secrets. The closed provider codec has symmetric finite bounds and preserves typed missing/null/boolean/decimal/redacted values without serializing arbitrary objects or identity sessions.

`tools/verify_audit_outbox.py` requires a separately owned fixture plus private `.env` connection file, initializes a new schema for each attempt, freezes actual sources before SDK work and retains every failed output. It never provisions or mutates an arbitrary external database. The declared fixture is an official PostgreSQL18 immutable image with a private retained volume and loopback-only published port. Windows.NET Npgsql reaches the WSL container through an owned Windows loopback/binary-stdio proxy; WSL.NET connects directly to WSL loopback. This is not native Windows PostgreSQL support. Private connection files, data volumes, keys, protocol bytes and credentials must not be exported.

The verifier runs the provider corpus, exits a writer process, restarts only the named owned server, then launches a separate reader/relay process against the same schema. It records actual SQL version and fsync/synchronous_commit/full_page_writes without changing them. Reopen/restart is not physical power-loss, all-provider, performance, durability-policy or production certification. Original benchmark gates remain unchanged; #3 (.NET 11 GA SDK/provider compatibility) closed on 2026-11-23 without qualifying this sample.


## Optional tenant outbox status

The selected `TenantChangeAuditOutboxStatusReader` uses a separate fresh `audit-outbox/tenant/inspect` context. Status is count/timestamp metadata only: pending, available (including expired claims), actively claimed, expired claims, provider-acknowledged delivered, oldest pending database enqueue timestamp and provider observation time. A materialized one-statement PostgreSQL clock and MVCC aggregate keep the partition coherent; this is not a claim of client freshness, a linearizable wall-clock observation, queue repair or relay authority.

The status query does not select payloads/receipts/principals and performs no claim, acknowledgement, release, sink append or domain mutation. Disabling status skips its source factory/work. The ordinary transaction/relay/history paths remain independent. A sink row after acknowledgement loss can coexist with pending1/delivered0; status does not equate sink presence with delivery acknowledgement. New owned schemas add database-generated `enqueued_at`; no historical fixture schema migration is run.

The additional `StatusChecks` corpus runs separately after the original34 cases, with original3 process/restart cases retained. It covers exact physical oldest timestamps and transitions, permissions/tenant partitions, post-query and actual lock-blocked PostgreSQL cancellation, and independently scheduled reads. SQL lock/expiry controls are owned test fixtures, not Engine runtime APIs. No metrics listener/background worker, payload endpoint, provider freshness or production qualification is installed.

## Optional cooperative relay budget

Projects can explicitly select `TenantChangeAuditOutboxRelay.ActivateWithBudget(true, relayTimeout, sourceFactory, sinkFactory, leaseDuration)` separately from the authority lease. A null budget preserves legacy work tokens and faults; Disabled skips bounds and factory work. Configured positive budgets up to one minute request cancellation through the same linked claim/sink/ack token, while release retains its independent five-second token. Uncooperative work is awaited; a budget does not promise forced termination or a completion latency. Late known leases are released. Caller/private cancellation classification uses observed signals, with caller precedence, rather than proving what caused a provider exit.

The added24-case corpus keeps the prior34 outbox,23 status and3 restart cases separate. Actual provider deadline controls tag a new instance of the same PostgreSQL adapter with an owned application name and observe its exact backend in a `Lock` wait before expiry: ACCESS EXCLUSIVE table locking blocks the real SKIP LOCKED claim statement; a row lock blocks real acknowledgement. Owned tasks are joined and backend quiescence checked before reuse. Other late/fault controls are explicitly delegate wrappers around or before SQL. Fresh authority, manual replay, idempotent sink and stale-lease fences preserve delivery uncertainty; a committed sink or acknowledgement is not rolled back by timeout. No retry, background relay, schema change, provider upgrade, original benchmark qualification or native Windows PostgreSQL claim is added.

## Bounded manual drain

The separate generated `outbox.drain` gateway calls `DrainAsync` through its own fresh checked service operation, action `relay`, rather than inheriting an ordinary relay or inspect grant. That separate operation grant is this consumer's policy; portable `DrainAsync` requires a live matching audit-outbox/tenant/relay scope rather than a particular operation ID. Projects choose finite caps up to16 batches,2048 observed acknowledgements and128 records per batch. Positive underfilled batches continue; zero acknowledgements stop with `NoProgress`, which does not establish a globally empty queue when other claims or writers exist. Record limits take precedence over tied batch limits. Scope rechecks inside one operation do not resolve identity providers again.

The new24-case actual PostgreSQL corpus retains the earlier84 cases separately. It covers actual partition/remaining caps, independently produced work after underfill, active claims with pending rows, partial and uncertain acknowledgements, independent cleanup, fail-fast poison behavior, fresh manual replay/dedup, and exact tenant/operation grants. Fault, budget and deterministic post-count clock controls are labeled wrappers; they do not measure physical timeout latency. Prior foreign-tenant partial relay exceptions are retained as original failures without importing their acknowledgement metadata into a new drain. There is no new status/history query, retry, outer release, scheduling/background service, overall timer, schema change or provider upgrade. Each selected cooperative budget still belongs to one batch.

## Optional total drain budget

The existing typed `DrainRequest` can explicitly select a nullable total timeout; legacy `Run` keeps the original `DrainAsync` path, while `RunWithTotalBudget(null)` exercises the new API's null policy. `DrainHost.RunWithTotalBudget` uses the same generated gateway and sample operation grant. `DrainWithBudgetAsync` accepts null for legacy tokens/error references, or a positive budget up to one minute spanning all batches and their awaited cleanup. Per-batch relay budgets remain independent. Cancellation requests cooperation; uncooperative I/O and cleanup are still awaited. No authority, schema, provider SQL, scheduling or retry behavior is added.

The added24-case corpus preserves the prior108 separately. Three tagged actual PostgreSQL controls observe Claim, sink and acknowledgement in owned backend Lock waits before total expiry, join owned tasks, check backend quiescence and manually replay under fresh authority. Other held/faulted phases are labeled wrappers with external watchdogs and unconditional unblock/join. Primary cancellation is selected before release from observed caller, total, then per-batch signals. Unrelated errors and an already selected primary remain unchanged when later signals arrive; release-only cancellation stays a cleanup error. Expiry during child cleanup retains interrupted acknowledgement counts and does not imply that a batch returned successfully. Counters are observations, not unique delivery or rollback guarantees.

## Optional exact audit receipt lookup

A separately selected `PostgresLookupSource` reads the existing final sink using a validated owned schema and parameterized tenant/receipt key; it does not change the original provider, pagination or SQL. The new typed lazy `LookupGateway` uses this sample's explicit `trail.lookup` operation grant and fresh audit-trail/tenant/read scope. That extra operation grant is sample policy; the portable reader itself checks the live history scope. No HTTP/GraphQL endpoint is installed. Disabled policy skips source/host factories; an enabled source can already be constructed when authorization denies a query, so denied-query-zero and disabled-factory-zero remain separate observations.

Pending or missing receipts return null as this provider's absence observation, not proof that a change never committed, delivery/health or global existence. The reader checks returned tenant and receipt before projecting a new immutable record under its captured read policy. Projects configure a new reader for a changed policy; richer rules cannot recover redacted or omitted values. Same GUIDs can exist independently in tenant A/B. The new24 cases preserve prior132 and include actual faulty stored key/payload identities, policy modes, original tokens/errors, scoped and caller post-I/O guards, owned held-task joins, scheduled concurrent reads and actual tagged PostgreSQL Lock cancellation/quiescence/reuse with unchanged rows. Wrapper controls and direct sink-row fixtures are labeled separately. No schema migration, provider upgrade, retention deletion, automatic retry, global lookup, snapshot or performance/production qualification is added.

## Optional exact resource history

An independent `PostgresResourceHistorySource` reads existing sink TEXT by exact physical tenant and native UUID after-position/order. It decodes the existing bounded codec, verifies physical tenant/receipt versus payload, then applies exact managed Ordinal resource kind/id matching and retains at most limit+1 matching records plus the current decoded candidate. This preserves valid legacy escaped NUL field values that SQL json/jsonb conversion would reject. Matching and unrelated NUL fixtures use unchanged AppendOnce and exact lookup. The earlier unexecuted JSONB proposal is retained as rejected preparation evidence. Candidate scans, decoding work, connection occupancy and reader disposal/drain are unbounded by page size and unmeasured; no total memory, hard I/O or performance bound is claimed. Malformed unrelated scanned payloads fail closed.

The fifth typed lazy `trail.resource-history` gateway uses an explicit sample grant and fresh audit-trail/tenant/read scope. Existing mutations continue to use their Composition host; this is generated Core plus checked tenant query dispatch, with no separately activated Composition query module or new endpoint. Typed cursor tenant/filter binding and ascending lowercase Guid-N ordinal are version1 selection contracts, not authenticity, entity authority, chronology or snapshot guarantees. Native PostgreSQL UUID order is compared to that canonical order with adversarial keys. Changing page size is supported. Before-bookmark inserts can be missed, later keys can appear and bookmark/other rows can be deleted while value continuation still works.

The new32-case corpus preserves prior156, original sources/SQL/schema/locks and security651. It includes exact Unicode/case/literal filters, physical key/payload poison including lookahead, projection/read-policy behavior, fresh grants, empty and record guards/owned held-task joins, actual tagged SQL Lock cancellation/quiescence/reuse and eight scheduled tenant reads. Disabled factory-zero and selected-but-denied query-zero remain separate. No legacy OFFSET behavior, retention, retry, background work, cryptographic cursor, global completeness or production qualification is added.


The optional indexed audit profile uses `IndexedProfileComposition` and the real Composition compiler/activator. Its Support module `audit.indexed.v1` first compiles a pure immutable plan; only a selected factory reads the ignored credential file, constructs `PostgresIndexedAuditStorage`, and explicitly calls `CreateNewAsync` or `OpenExistingAsync`. The returned `ActivationLease` owns the client. Disabled configuration skips credentials, construction and SQL. Invalid configuration/selected arguments and pre-cancelled activation stop before the factory. Initialization failure disposes only the owned client; it does not claim committed or uncertain DDL was rolled back or deleted. Disposal latches rejection of new work, waits for caller-owned active operations, and disposes the owned data source without global pool changes.

The new versioned table is created only inside an already owned fixture schema. `CreateNew` never adopts or overwrites an existing table. `OpenExisting` performs read-only, coherent, closed-shape catalog validation and fails on missing/incompatible version, columns, types, collation, defaults, generated/domain columns, constraints, indexes, RLS, user triggers/rules or inheritance. Fixture corruption/restoration is explicit test setup, never automatic profile repair. The validated shape is point-in-time evidence; later privileged DDL is outside that assertion.

Append atomically derives physical tenant/receipt/resource metadata and the existing TEXT payload from one record. Exact replay and concurrent equal writers yield one visible record per tenant/receipt; this does not assert an absence of MVCC tuple versions, write amplification or vacuum work. Conflicting payload or physical metadata fails without overwrite/repair. Lookup and indexed keyset queries validate touched physical metadata against decoded payload, including lookahead. A selective query can miss an unrelated corrupted metadata value; this is not continuous integrity or authenticity evidence. Existing typed generated relay/lookup/resource-history gateways and their fresh authority checks are reused, with the current reader projection policy. This profile adds no endpoint, operation, grant, schema migration, backfill, dual-write or automatic cutover. Legacy delivered history and new selected history remain distinct; a delivered flag does not attest a later destination.

The additional 32 indexed checks preserve the prior 188 provider checks and 651 security checks. They cover actual Composition lifecycle, corrupt/open/no-repair controls (including PostgreSQL18 NOT VALID not-null constraints), equal/conflicting scheduled writers, max128 ASCII tenant/kind with512 CJK resource characters and escaped NUL fields, tenant/resource isolation, old outbox→new sink and lost-ack replay/fencing, current policy/denial, and tagged actual SQL Lock cancellation followed by quiescence and manual reuse. Held SQL operations have independent watchdogs and finally cancel/unlock/join controls.

A separately declared4096-row fixture records two exact default-planner `EXPLAIN(ANALYZE,BUFFERS,FORMAT JSON,TIMING OFF)` observations of the runtime resource SELECT, catalog inventory and actual planner settings. It uses two tenants×2048 rows,128 resources×16 rows per tenant; tenantA/document/item-064 limit8 returns1025..1032, then1033..1040 after the bookmark. Seeding/ANALYZE precede the observations. No planner coercion, favorable rerun, timing gate, speedup, total IO/memory or write-cost qualification is inferred. The unchanged Engine component/hosted CI proofs remain baseline evidence rather than new-profile execution; Windows/WSL security/provider runs are separately recorded.


Optional cooperative read budgets use `ActivateWithBudget(policy, readTimeout, sourceFactory)` on the existing history, receipt lookup and resource-history readers. Original `Activate` and null-budget selection preserve the original provider token/fault and legacy guard path. A configured positive budget (at most one minute) passes a linked cancellation token and vetoes late successful records, nulls and empty pages. Caller cancellation takes precedence when both signals are observed at primary selection. Unrelated OCE with neither signal and every non-OCE failure retain their declared identities. This is cooperative cancellation: uncooperative provider work remains awaited; it is not a hard database deadline or response-delivery guarantee.

The 24 additional checks follow the untouched217 main/3 restart cases (prior220, including its unchanged single4096-row planner corpus and Pooling=false). Five actual PostgreSQL profiles are exercised: legacy history/lookup/resource and indexed lookup/resource. Indexed storage does not acquire a tenant-wide history port. The additive local typed `ReadBudgetHistoryGateway` serves the existing `trail.history` operation semantics without a new HTTP endpoint or grant. Original five service registry declarations are reconstructed byte-for-byte after removing that sixth declaration; security registry0534 remains unchanged. Existing lookup/resource gateway source and all provider SQL/schema/package locks stay unchanged.

Actual cancellation cases observe the exact owned application/schema/query/backend in SQL Lock before the caller or private signal, then join the task, observe backend quiescence and reuse the source. Legacy history is tagged by its unique connection ApplicationName with its original SQL text; it gains no SQL comment. Six-second system budgets and independent30-second test watchdogs are control bounds, not latency or scheduling evidence. Watchdogs remain outside expected-product-failure capture. Held post-SQL wrappers are explicitly distinct from actual SQL deadline evidence and always force-unblock/cancel/join in finally. The post-I/O scope test proves latched checked-scope expiry despite restoring the scope clock; fresh external authority revocation is tested on a separate dispatch before query. The trusted scope clock is not a custom read-budget timer.


The optional indexed receipt lookup host maps HTTPS POST `/audit/receipts/lookup` and/or GraphQL `trailReceipt` through explicit primitive wire contracts to the existing typed generated `LookupGateway`. It runs actual established JWT authentication, request-owned identity mapping and fresh injected membership/resource/RBAC-ABAC checks. Tenant and receipt DTO values grant no authority. It reuses the checked lookup reader, captured read policy and optional cooperative budget; null absence remains successful null. Resource-history transport, legacy HTTP lookup and endpoint changes to existing hosts are outside this profile.

Composition is compiled before owned security/source/credential/TLS/configuration callbacks. Both transports disabled returns an inert host with zero owned activation. A selected transport requires security; selected invalid budgets reject before callbacks. Returned invalid security/read policy may reject after its factory but before source activation. The selected factory transfers a newly owned uninitialized `PostgresIndexedAuditStorage`; host initialization calls read-only `OpenExisting` only. Fixture table creation/seeding is separate. Startup inventory connections are recorded separately from request LookupQueries. The host never creates/migrates/backfills a missing profile.

The host closes admission synchronously and joins all admitted bridge work before source disposal, including stop failure and client abort. A client task returning does not establish server/backend completion. The test-only token hook holds post-SQL work without receiving raw records; every held callback and host disposal is force-unblocked/cancelled/joined in finally. Actual SQL Lock cancellation has its own exact application/query/backend witness and quiescence/reuse controls. Reader budgets end before wire mapping/serialization/flush and are cooperative, not hard SQL or response-delivery deadlines. Existing generic internal.error redaction and status semantics remain.

28 additional checks (four shared controls and twelve per transport) follow the untouched244 provider checks, including the existing single4096-row default-planner fixture and Pooling=false. The651 security checks and both generated registries remain unchanged (servicee3a87d/security0534). New wire proof covers current projected primitive fields/resource kind/provenance, null/pending-to-published lookup, same-receipt A/B and scheduled/sibling isolation, actual JWT/role/attribute denial, same-token fresh revocation, malformed/forged input, actual SQL cancellation, uncooperative late veto, positive client-before-server completion, cleanup order and provider redaction. Local signed token fixtures are not real IdP/session qualification; no original benchmark, all-provider or production acceptance is inferred.


Resource history can be independently selected on the same host with init-only `ReceiptLookupEnabled` (default true) and `ResourceHistoryEnabled` (default false). The original four constructor/Deconstruct positions, Activate signature and default receipt counters remain. Both reads off or both transports off yields an inert host with zero callbacks and no listener, including unused invalid budgets. Resource-only/combined modes share one OpenExisting source/security/admission/drain; disabled operations have no mapped route/GraphQL field or reader work.

HTTPS POST `/audit/resources/history` and GraphQL `trailResourceHistory` bind primitive tenant/kind/id/limit/cursor DTOs to the existing typed ResourceHistoryGateway. Pure validation checks bounds, limit1..200/nonempty cursor Guid and Ordinal cursor/request consistency before query. The checked Core reader independently validates authorized tenant, returned identities/order/cursor and immutable policy. A resource-history grant is distinct from receipt/history/entity permissions. Filter and cursor values do not grant entity access or tenant authority. Resource counters/tokens/token-only hooks are separate from the original lookup probes.

Pagination uses receipt UUID/Guid-N key order, including changing page sizes, terminal underfill, empty pages and value bookmarks whose original row no longer exists. Inserts/deletions can alter continuation; no chronology, stable snapshot, signed cursor or unscanned-row integrity claim follows. The concrete indexed source uses limit+1 lookahead; underfilled nonterminal Core wrapper behavior is not attributed to it. Read budgets are per invocation and exclude page mapping/serialization/flush; entry limits are not byte or latency limits.

36 additional checks (four shared and16 each HTTP/GraphQL) append after the original272 provider prefix and leave651 security, e3/0534 registries, the single4096 planner fixture, Pooling=false, SQL/schema/locks/packages and benchmark criteria unchanged. Actual wire controls include filters/CJK/NUL fields, UUID order, default50/max200/changed limits, mutable/deleted bookmarks, pending publication, projection, input/cursor rejection with zero queries, actual JWT/RBAC/ABAC/fresh same-token revocation, tenant/sibling/worker isolation, resource-tag SQL cancellation/quiescence/reuse, poison/lookahead redaction and held empty/page ownership. Mixed lookup/resource and client-before-server-completion tests join all admitted work before one source disposal, including stop failure. All owned worker/client/disposal tasks are unconditionally joined after finally cancellation/unlock/release; no caller completion is treated as server completion. Local indexed/token fixtures remain M0 and establish no external IdP, native Windows database, hosted resource profile, performance or production qualification.


### Optional audit-read concurrency admission (experimental)

Set `AuditReceiptTransportOptions.ConcurrencyLimits = new AuditReadConcurrencyLimits(total, perTenant)` to share one host-owned limit across receipt lookup and resource history, HTTP and GraphQL. Null keeps the original unlimited path; disabled read/transport profiles do no budget work. Selected limits must be positive with perTenant no greater than total.

Admission uses the existing Engine tenant concurrency budget after fresh JWT, membership, resource and RBAC/ABAC authorization. A saturated operation returns `operation.capacity_exceeded` (HTTP503 or GraphQL error) before handler/source work. Tenant A saturation does not consume tenant B allowance below the total cap. This is per host in-flight dispatch capacity, without a queue, fairness, distributed limit or throughput qualification.

The aggregate `ConcurrencySnapshot` contains counts only. Capacity covers protected handler dispatch and cleanup; authentication, response mapping, serialization and network flush are outside it. Cooperative cancellation does not abandon held server work or release its slot early. Shutdown permanently closes both admissions and joins all owned work before disposing the shared source, even when app stopping fails.

`AuditReadAdmissionChecks.cs` declares24 consumer cases in addition to the original308 provider cases: actual HTTPS HTTP/GraphQL, same-ID A/B isolation, authorization before capacity, cross-transport sharing, positive scheduled overlap, redacted faults, cancellation/timeouts and mixed shutdown. Execution results and proof limits are recorded by the verifier and Docs delivery; source presence alone is not a test pass.
# Offline audit-read contracts

After building, export selected structural OpenAPI3.1 and GraphQL SDL to a new directory:

```powershell
dotnet PostgresAuditOutbox.Consumer.dll --export-audit-contracts=<new-directory> --http=true --graphql=true --receipt=true --resource=true --security=true
```

The export branch runs before connection-file parsing and requires no DB, TLS keys or authentication credentials. Boolean flags accept only `true`/`false`; defaults match the host (HTTP/GraphQL/receipt/security on, resource history off). Selected security/read settings must be compatible; inert profiles ignore unused read settings. All-off publishes only a manifest.

Runtime HTTP mapping, GraphQL registration and export use one typed catalog and the existing binding objects. OpenAPI uses the actual serializer metadata, an object-only request envelope, nullable successful roots and adapter errors including503. SDL is compiled by an explicitly owned offline GraphQL provider, which is disposed even if schema compilation fails. Disabled GraphQL does no registration/schema work. The six generated operation IDs are recorded without invoking any handler factory; selected read IDs are a subset.

The artifact manifest records selected IDs, UTF8/LF byte lengths and SHA256 values. Returned bytes are detached per call. Publication requires an existing trusted plain parent and a new destination; it creates new staging files and promotes without overwriting existing output. Failed/partial staging remains available for inspection. Observed paths do not defend hostile filesystem races.

These are structural documents, not validation or authorization capabilities. Custom limit1..200/default50 and cursor bounds, Unicode/duplicate/body/depth checks, current read policy, JWT trust and fresh tenant membership/resource/RBAC-ABAC still apply. Generic bearer metadata chooses no algorithm, issuer, audience or grant. No WebApplication, source, budget, TLS read, authority call or network introspection endpoint is activated by export. Existing M0, unsigned-bookmark, cooperative-budget and provider/production limitations remain.
