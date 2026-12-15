# Tenant retrieval isolation fixture

This executable covers a small part of Tier F for Engine [#7](https://github.com/Cephalon-Labs/Cehpalon-Engine/issues/7) and [#17](https://github.com/Cephalon-Labs/Cehpalon-Engine/issues/17).
It runs Engine tenant dispatch against a scripted in-process index. It needs no credentials, network service, model weights or paid provider. Runtime maturity remains M0.

## Run from the Samples root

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

## What the controls check

- The request contains only a question. The host proposes a collection route. Engine checks the test identity, current membership, resource and policy on each dispatch. Two foreign routes, missing identity, policy denial, revoked membership and pre-cancellation stop before handler creation. A disabled registration has no callable operation.
- The handler derives the filter from the checked context. Fault injection drops or changes that filter and verifies that the index receives no call.
- Two tenants each have local IDs 1 through 6 with distinct text. The index filters before scoring six candidates by exact cosine over scripted 1,024-dimensional vectors. It returns five in descending score order, breaking ties by ascending local ID. All B scores exceed all A scores globally. A must receive IDs 5, 6, 4, 3, 2 and B must receive 1, 2, 3, 4, 5 with matching text and scoped citations.
- Two additional calls deliberately substitute a foreign final chunk or citation with the same local ID. The handler validates the entire batch before projecting any passages. Both calls must produce the same generic denial as an unauthorized dispatch.

The test assumes truthful tenant labels on indexed data. It does not prove resistance to mislabelled content, atomic in-flight revocation or isolation in telemetry, model input and tools.

## Remaining workload

Provider adapters, tool authorization, quotas, timeouts, failure handling, cost and token budgets, and adversarial evaluations remain separate work.

W0 selects Ollama 0.40.11 + pinned official Qwen3 generation/embedding GGUF + Qdrant 1.20.0, Keycloak 26.8.1 for real-provider identity, and llama.cpp 0.7.0 as a second inference adapter. Workload: 10 tenants, 2,000 chunks, 200 bilingual gold cases +100 negative cases; semantic Hit@5/mean Recall@5 budgets 95%/90%, grounded-answer budget 90%, unauthorized tool effects and tenant leaks zero. Fixture, retrieval and real-model proof tiers stay separate; model node resource target is 8 vCPU/16 GiB. No model weights were downloaded or executed.

- [ADR-0004 and publisher artifact identities](https://github.com/Cephalon-Labs/Cehpalon-Engine-Docs/blob/main/internal/adr/ADR-0004-ai-retrieval-profile.md)
- [Full protocol and gates](https://github.com/Cephalon-Labs/Cehpalon-Engine-Docs/blob/main/internal/validation/ai-retrieval-workload.md)
