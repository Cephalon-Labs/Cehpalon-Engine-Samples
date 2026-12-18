# Tenant retrieval isolation fixture

This executable exercises Engine tenant dispatch for [#7](https://github.com/Cephalon-Labs/Cehpalon-Engine/issues/7) and [#17](https://github.com/Cephalon-Labs/Cehpalon-Engine/issues/17).
The default Tier F fixture uses a scripted in-process index. An optional Linux runner repeats the shared controls against Qdrant 1.20.0. Both modes use synthetic identities and vectors. Neither runs a model or measures retrieval quality. Runtime maturity remains M0.

## Prepare a bilingual evaluation

Generate and verify the [Thai and English candidate corpus](corpus/README.md) separately from the isolation fixtures.
The [local embedding smoke test](embedding/README.md) checks the pinned Qwen model with a small set of inputs.
Hosted CI checks the generator and adapter offline and publishes only the candidate manifest for this job.
Human review of the labels and retrieval evaluation are still pending.

## Join embeddings to scoped Qdrant search

On Linux amd64 with the SDK, Engine revision and Docker setup below, use a new output directory for each attempt.
The [local adapter](embedding/README.md) describes the three pinned input files. The runner verifies their hashes.
From a clean Samples checkout, run

```sh
python3 -B ai-retrieval/run-qdrant.py --dotnet "$(command -v dotnet)" \
  --engine-root ../Cehpalon-Engine --output .local/joined/qwen-01 \
  --embedding qwen --model "$MODEL" --archive "$ARCHIVE" --libgomp "$LIBGOMP"
```

For a CI control without weights, pass `--embedding scripted` and omit all three file arguments.
This mode uses a deterministic byte-based substitute for tokenization and inference. Both modes use live
Qdrant and the same .NET dispatcher. Omitting `--embedding` keeps the original fixed-vector control below.

The controller embeds [12 synthetic policies](policies.json) before serving any requests. A and B reuse
local IDs 1–6. Trusted fixture membership selects the authorized scope. The .NET handler checks access
before sending the question to a private loopback bridge. Python renders the query instruction and
tokenizes it before inference. The consumer validates the normalized 1,024-dimensional vector, constructs
the tenant filter and submits the search. The observer rejects any change to the vector or query shape
before forwarding to Qdrant with the read-only key. This test uses temporary keys over local HTTP.

For every search, independently compute cosine similarity over that tenant's six document vectors.
Order by descending score then ascending local ID. Fail the fixture if any adjacent scores differ by
at most 0.00002, including fifth and sixth. Require the exact five point IDs and payloads and an absolute
score error at most 0.00001. The handler validates every text and citation before releasing any results.

Expect 20 controls in `report.json`. Disabled, denied and pre-cancelled dispatches issue no provider calls.
Eight query requests include one oversized rendered input rejected before inference. Seven embeddings
lead to six searches because one dispatch cancels immediately after embedding. Another cancels after
search and before release. Three cases inject a foreign hit, a foreign citation or a duplicate ID after
search. Three separate simulated HTTP responses exercise timeout, wrong dimensions and nonfinite input
without contacting either provider. The two successful searches must match the independent ranking.
The evidence covers fixture identity and deterministic cancellation boundaries. It does not measure
in-flight model interruption, bilingual retrieval quality, Keycloak propagation or Tier R qualification.

## Run the scripted controls from the Samples root

Use .NET SDK 11.0.100 and the matching Engine checkout. Adjust the Engine path if the repositories are in separate worktrees. In PowerShell 7, run

```powershell
$engine = (Resolve-Path ../Cehpalon-Engine).Path
$project = 'ai-retrieval/TenantRetrieval.Fixture.csproj'
$report = "$PWD/.local/tenant-retrieval/$([guid]::NewGuid()).json"
dotnet restore $project --configfile NuGet.Config --locked-mode "-p:EngineRoot=$engine" &&
    dotnet build $project -c Release --no-restore -warnaserror "-p:EngineRoot=$engine" &&
    dotnet ai-retrieval/bin/Release/net11.0/TenantRetrieval.Fixture.dll "--output=$report"
```

Expect exit code zero, 13 passing controls and four scripted index calls. The report contains the tier, fixed control names and call count. The runner requires an absolute path and refuses to overwrite an existing file.

## Run the Qdrant controls from the Samples root

Use Linux x86-64, local Docker on its default Unix socket, Python 3.11+, SDK 11.0.100 and clean checkouts of Samples and [Engine at c71e250](https://github.com/Cephalon-Labs/Cehpalon-Engine/tree/c71e2500e8db0d11076798affc4a0739741986ac). Choose a new output directory under `.local` for each attempt.

```bash
python3 -B ai-retrieval/run-qdrant.py --dotnet "$(command -v dotnet)" \
  --engine-root ../Cehpalon-Engine --output .local/qdrant/attempt-01
```

The [runner](run-qdrant.py) creates a disposable Qdrant instance, seeds 12 points in the shared `policies` collection and verifies a tenant keyword index. Its unfiltered control must return B in all five leading positions. The runner supplies the `--qdrant` consumer with a loopback `QDRANT_URL` and a temporary read-only `QDRANT_KEY`. Keep both keys private. This setup uses plain HTTP on loopback for local tests only.

The consumer sends two exact cosine queries over the named `policy_v1` vector. Each request includes the checked tenant as a mandatory match condition before ranking. The read-only key by itself can read both tenants. The adapter disables redirects and proxies, bounds each request to ten seconds and buffers at most 64 KiB per response.

Inspect `report.json` in the attempt directory for `status=passed`, 11 controls, `providerCalls=2` and verified cleanup. The call count covers consumer queries. It excludes setup, permission probes and the independent unfiltered control. This experiment uses scripted embeddings and fixture identity, so Tier R remains open.

## What the controls check

- The request contains only a question. The host proposes a collection route. Engine checks the test identity, current membership, resource and policy on each dispatch. Two foreign routes, missing identity, policy denial, revoked membership and pre-cancellation stop before handler creation. A disabled registration has no callable operation.
- The handler derives the filter from the checked context. Fault injection drops or changes that filter and verifies that the index receives no call.
- Both tenants have local IDs 1 through 6 with distinct text. The 1,024-dimensional vectors have only two relevant components. The query starts with `[1, 0]` and A's points with `[1, max(1, 6 - id)]`. B's points start with `[1, 0]`, except that Qdrant uses `[1, 0.25]` for B6 to avoid a tie at the cutoff. All B scores exceed all A scores globally. The scripted index also records every scored tenant to verify filtering before scoring.
- Sorting by descending score and then ascending local ID must return 5, 6, 4, 3, 2 for A and 1, 2, 3, 4, 5 for B. Qdrant point IDs are 1 through 6 for A and 7 through 12 for B. The adapter checks the point ID and payload tenant. The shared handler requires five distinct local IDs with the expected text and scoped citations before releasing any passages.
- Two additional scripted calls deliberately substitute a foreign final chunk or citation with the same local ID. Both calls must produce the same generic denial as an unauthorized dispatch.

The fixture knows the exact expected content of each synthetic passage. Production ingestion, atomic in-flight revocation and isolation in telemetry, model input and tools remain outside this proof.

## Remaining workload

Full provider conformance, tool authorization, quotas, timeouts, failure handling, cost and token budgets, and adversarial evaluations remain separate work.

W0 selects Ollama 0.40.11 + pinned official Qwen3 generation/embedding GGUF + Qdrant 1.20.0, Keycloak 26.8.1 for real-provider identity, and llama.cpp 0.7.0 as a second inference adapter. Workload: 10 tenants, 2,000 chunks, 200 bilingual gold cases +100 negative cases; semantic Hit@5/mean Recall@5 budgets 95%/90%, grounded-answer budget 90%, unauthorized tool effects and tenant leaks zero. Fixture, retrieval and real-model proof tiers stay separate; model node resource target is 8 vCPU/16 GiB. Only the local Qwen mode above runs an embedding model.

- [ADR-0004 and publisher artifact identities](https://github.com/Cephalon-Labs/Cehpalon-Engine-Docs/blob/main/internal/adr/ADR-0004-ai-retrieval-profile.md)
- [Full protocol and gates](https://github.com/Cephalon-Labs/Cehpalon-Engine-Docs/blob/main/internal/validation/ai-retrieval-workload.md)
