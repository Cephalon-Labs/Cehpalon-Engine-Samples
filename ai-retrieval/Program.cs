using System.Text.Json;
using Cehpalon.Engine.Core;
using Cehpalon.Engine.Tenancy;

const string prefix = "--output=";
var live = args.Length == 2 && args.Contains("--qdrant");
var reportArg = args.FirstOrDefault(arg => arg.StartsWith(prefix, StringComparison.Ordinal));
if ((!live && args.Length != 1) || reportArg is null || !Path.IsPathFullyQualified(reportArg[prefix.Length..]))
{
    Console.Error.WriteLine("Specify [--qdrant] --output=<absolute path to a new JSON report>.");
    return 2;
}

var output = reportArg[prefix.Length..];
var a = new TenantId("A");
var b = new TenantId("B");
var alice = new FixtureIdentityHandler(a);
var bob = new FixtureIdentityHandler(b);
IRetrievalIndex index = live ? new QdrantIndex() : new ScriptedIndex(a, b);
var factories = 0;
var passed = new List<string>();

TenantOperationDispatcher Create(FixtureIdentityHandler authority, TenantId route,
    Func<TenantOperationContext, TenantId?>? filter = null, bool enabled = true)
{
    var registry = new TenantOperationRegistryBuilder();
    if (enabled)
        registry.Register<Search, Passage[]>("policies.search", "search", "collection",
            request => request, _ => new(route, "policies"), () =>
            {
                factories++;
                return new RetrievalHandler(index, filter ?? (context => context.Tenant));
            });
    return new(registry.Build(), new(authority, new([FixtureIdentityHandler.Issuer], ["fixture"]),
        authority, authority, TimeSpan.FromMinutes(1), authority));
}

static ValueTask<OperationResult<Passage[]>> Dispatch(TenantOperationDispatcher dispatcher, CancellationToken token = default)
    => dispatcher.DispatchAsync<Search, Passage[]>("policies.search", new(ScriptedIndex.Question),
        new("tenant-retrieval-fixture"), token);

async Task CheckAllowed(TenantOperationDispatcher dispatcher, TenantId tenant, int[] ids)
{
    var before = index.Calls;
    var result = await Dispatch(dispatcher);
    var expected = ids.Select(id => new Passage($"policy-{tenant.Value}-{id}", $"{tenant.Value}/{id}"));
    if (!result.IsSuccess || !result.Value.SequenceEqual(expected) || index.Calls != before + 1 ||
        (index is ScriptedIndex scripted && !scripted.Scored.SequenceEqual(Enumerable.Repeat(tenant, 6))))
        throw new InvalidOperationException("Unexpected ranking, scope, text or citation.");
    passed.Add($"scoped-top-five-{tenant.Value}");
}

async Task CheckDenied(string name, TenantOperationDispatcher dispatcher, int expectedFactories = 0, int expectedCalls = 0)
{
    var before = (factories, index.Calls);
    var result = await Dispatch(dispatcher);
    if (result.IsSuccess || result.Error.Code != "access.denied" || result.Error.Message != "Access denied." ||
        (factories - before.factories, index.Calls - before.Calls) != (expectedFactories, expectedCalls))
        throw new InvalidOperationException($"Failed denial control: {name}.");
    passed.Add(name);
}

var disabled = await Dispatch(Create(alice, a, enabled: false));
if (disabled.IsSuccess || disabled.Error.Code != "operation.not_found" || factories != 0 || index.Calls != 0)
    throw new InvalidOperationException("Disabled retrieval must be absent.");
passed.Add("disabled");

var forA = Create(alice, a);
var forB = Create(bob, b);
try
{
    await Dispatch(forA, new CancellationToken(canceled: true));
    throw new InvalidOperationException("Expected cancellation.");
}
catch (OperationCanceledException) when (factories == 0 && index.Calls == 0)
{
    passed.Add("pre-cancelled");
}

try
{
    await CheckAllowed(forA, a, [5, 6, 4, 3, 2]);
    await CheckAllowed(forB, b, [1, 2, 3, 4, 5]);
}
catch (Exception) when (live)
{
    // Neither provider messages nor raw payloads belong in proof logs.
    Console.Error.WriteLine("Qdrant query or scoped result validation failed.");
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

try
{
    Directory.CreateDirectory(Path.GetDirectoryName(output)!);
    await using var stream = new FileStream(output, FileMode.CreateNew, FileAccess.Write);
    if (live)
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
