using System.Text.Json;
using Cehpalon.Engine.Core;
using Cehpalon.Engine.Tenancy;

const string prefix = "--output=";
var live = args.Length == 2 && args.Contains("--qdrant");
var embedded = args.Length == 2 && args.Contains("--embedded");
var reportArg = args.FirstOrDefault(arg => arg.StartsWith(prefix, StringComparison.Ordinal));
if ((!live && !embedded && args.Length != 1) || reportArg is null || !Path.IsPathFullyQualified(reportArg[prefix.Length..]))
{
    Console.Error.WriteLine("Specify [--qdrant|--embedded] --output=<absolute path to a new JSON report>.");
    return 2;
}

var output = reportArg[prefix.Length..];
var a = new TenantId("A");
var b = new TenantId("B");
var alice = new FixtureIdentityHandler(a);
var bob = new FixtureIdentityHandler(b);
var joined = embedded ? new EmbeddedIndex() : null;
IRetrievalIndex index = joined is not null ? joined : live ? new QdrantIndex() : new ScriptedIndex(a, b);
var factories = 0;
var passed = new List<string>();
var observedIds = new Dictionary<string, int[]>();

string ExpectedText(TenantId tenant, int id) => joined?.ExpectedText(tenant, id) ?? $"policy-{tenant.Value}-{id}";

(int Factories, int Requests, int Simulated, int Searches) Counts()
    => (factories, joined?.Requests ?? 0, joined?.SimulatedRequests ?? 0, index.Calls);

void VerifyDelta((int Factories, int Requests, int Simulated, int Searches) before, int handlers,
    int searches, int requests = 0, int simulated = 0)
{
    if (Counts() != (before.Factories + handlers, before.Requests + requests,
            before.Simulated + simulated, before.Searches + searches))
        throw new InvalidOperationException("Unexpected handler or provider call count.");
}

TenantOperationDispatcher Create(FixtureIdentityHandler authority, TenantId route,
    Func<TenantOperationContext, TenantId?>? filter = null, bool enabled = true)
{
    var registry = new TenantOperationRegistryBuilder();
    if (enabled)
        registry.Register<Search, Passage[]>("policies.search", "search", "collection",
            request => request, _ => new(route, "policies"), () =>
            {
                factories++;
                return new RetrievalHandler(index, filter ?? (context => context.Tenant), ExpectedText);
            });
    return new(registry.Build(), new(authority, new([FixtureIdentityHandler.Issuer], ["fixture"]),
        authority, authority, TimeSpan.FromMinutes(1), authority));
}

static ValueTask<OperationResult<Passage[]>> Dispatch(TenantOperationDispatcher dispatcher,
    CancellationToken token = default, string question = ScriptedIndex.Question)
    => dispatcher.DispatchAsync<Search, Passage[]>("policies.search", new(question),
        new("tenant-retrieval-fixture"), token);

async Task CheckAllowed(TenantOperationDispatcher dispatcher, TenantId tenant, int[] ids)
{
    var before = Counts();
    var question = embedded && tenant.Equals(b) ? "นโยบายการลาคืออะไร" : ScriptedIndex.Question;
    var result = await Dispatch(dispatcher, question: question);
    VerifyDelta(before, 1, 1, embedded ? 1 : 0);
    if (!result.IsSuccess)
        throw new InvalidOperationException("Expected successful retrieval.");
    if (embedded)
    {
        // The controller independently checks these local IDs against its scoped cosine oracle.
        ids = result.Value.Select(passage => Enumerable.Range(1, 6)
            .Single(id => passage.Citation == $"{tenant.Value}/{id}")).ToArray();
        if (ids.Length != 5 || ids.Distinct().Count() != 5)
            throw new InvalidOperationException("Expected five distinct scoped IDs.");
        observedIds.Add(tenant.Value, ids);
    }
    var expected = ids.Select(id => new Passage(ExpectedText(tenant, id), $"{tenant.Value}/{id}"));
    if (!result.Value.SequenceEqual(expected) ||
        (index is ScriptedIndex scripted && !scripted.Scored.SequenceEqual(Enumerable.Repeat(tenant, 6))))
        throw new InvalidOperationException("Unexpected ranking, scope, text or citation.");
    passed.Add($"scoped-top-five-{tenant.Value}");
}

async Task CheckDenied(string name, TenantOperationDispatcher dispatcher, int expectedFactories = 0, int expectedCalls = 0)
{
    var before = Counts();
    var result = await Dispatch(dispatcher);
    VerifyDelta(before, expectedFactories, expectedCalls, embedded ? expectedCalls : 0);
    if (result.IsSuccess || result.Error.Code != "access.denied" || result.Error.Message != "Access denied.")
        throw new InvalidOperationException($"Failed denial control: {name}.");
    passed.Add(name);
}

var disabled = await Dispatch(Create(alice, a, enabled: false));
if (disabled.IsSuccess || disabled.Error.Code != "operation.not_found" || Counts() != default)
    throw new InvalidOperationException("Disabled retrieval must be absent.");
passed.Add("disabled");

var forA = Create(alice, a);
var forB = Create(bob, b);
try
{
    await Dispatch(forA, new CancellationToken(canceled: true));
    throw new InvalidOperationException("Expected cancellation.");
}
catch (OperationCanceledException) when (Counts() == default)
{
    passed.Add("pre-cancelled");
}

try
{
    await CheckAllowed(forA, a, [5, 6, 4, 3, 2]);
    await CheckAllowed(forB, b, [1, 2, 3, 4, 5]);
}
catch (Exception) when (live || embedded)
{
    // Neither provider messages nor raw payloads belong in proof logs.
    Console.Error.WriteLine("Query or scoped result validation failed.");
    return 1;
}
await CheckDenied("foreign-route-a-to-b", Create(alice, b));
await CheckDenied("foreign-route-b-to-a", Create(bob, a));
alice.SignedIn = false;
await CheckDenied("missing-identity", forA);
alice.SignedIn = true;
alice.AllowSearch = false;
await CheckDenied("policy-revoked", forA);
alice.AllowSearch = true;
await CheckDenied("missing-filter", Create(alice, a, _ => null), 1);
await CheckDenied("mismatched-filter", Create(alice, a, _ => b), 1);
if (index is ScriptedIndex scripted)
{
    scripted.Inject = Fault.ForeignChunk;
    await CheckDenied("foreign-final-chunk", forA, 1, 1);
    scripted.Inject = Fault.ForeignCitation;
    await CheckDenied("foreign-final-citation", forA, 1, 1);
    scripted.Inject = Fault.None;
}
alice.Active = false;
await CheckDenied("membership-revoked", forA);

if (joined is not null)
{
    alice.Active = true;
    async Task Reject<TException>(string name, string question, bool simulated) where TException : Exception
    {
        var before = Counts();
        joined.Simulation = simulated ? new SimulatedEmbedding(name) : null;
        try
        {
            await Dispatch(forA, question: question);
        }
        catch (TException)
        {
            VerifyDelta(before, 1, 0, simulated ? 0 : 1, simulated ? 1 : 0);
            passed.Add(name);
            return;
        }
        finally
        {
            joined.Simulation = null;
        }
        throw new InvalidOperationException("Expected a rejected embedding request.");
    }

    async Task Cancel(string name, bool afterSearch)
    {
        using var source = new CancellationTokenSource();
        var before = Counts();
        if (afterSearch) joined.AfterSearch = source.Cancel;
        else joined.AfterEmbedding = source.Cancel;
        try
        {
            await Dispatch(forA, source.Token);
        }
        catch (OperationCanceledException error) when (source.IsCancellationRequested && error.CancellationToken == source.Token)
        {
            VerifyDelta(before, 1, afterSearch ? 1 : 0, 1);
            passed.Add(name);
            return;
        }
        finally
        {
            joined.AfterEmbedding = joined.AfterSearch = null;
        }
        throw new InvalidOperationException("Expected cancellation before releasing results.");
    }

    try
    {
        await Reject<QueryTooLongException>("overlength", string.Concat(Enumerable.Repeat(" a", 256)), false);
        await Reject<TimeoutException>("embedding-timeout", ScriptedIndex.Question, true);
        await Reject<InvalidDataException>("wrong-dimension", ScriptedIndex.Question, true);
        await Reject<InvalidDataException>("nonfinite", ScriptedIndex.Question, true);
        await Cancel("cancel-after-embedding", false);
        await Cancel("cancel-after-search", true);
        joined.ReplaceLast = hits => hits[^1] with { Tenant = b, Text = ExpectedText(b, hits[^1].Id) };
        await CheckDenied("foreign-final-chunk", forA, 1, 1);
        joined.ReplaceLast = hits => hits[^1] with { Citation = $"B/{hits[^1].Id}" };
        await CheckDenied("foreign-final-citation", forA, 1, 1);
        joined.ReplaceLast = hits => hits[0];
        await CheckDenied("duplicate-final-id", forA, 1, 1);
    }
    catch (Exception)
    {
        Console.Error.WriteLine($"Embedded retrieval control failed after {passed.Count} checks.");
        return 1;
    }
}

try
{
    Directory.CreateDirectory(Path.GetDirectoryName(output)!);
    await using var stream = new FileStream(output, FileMode.CreateNew, FileAccess.Write);
    if (joined is not null)
        await JsonSerializer.SerializeAsync(stream, new { provider = "embedded-qdrant", passed, ids = observedIds,
            embeddingRequests = joined.Requests, searches = joined.Calls, simulatedRequests = joined.SimulatedRequests });
    else if (live)
        await JsonSerializer.SerializeAsync(stream, new { provider = "qdrant", passed, providerCalls = index.Calls });
    else
        await JsonSerializer.SerializeAsync(stream, new { tier = "F", passed, providerCalls = index.Calls });
}
catch (Exception error) when (error is IOException or UnauthorizedAccessException or ArgumentException)
{
    Console.Error.WriteLine("Cannot create report. Choose a new, writable file path.");
    return 2;
}
Console.WriteLine($"Passed {passed.Count} tenant retrieval controls.");
return 0;
