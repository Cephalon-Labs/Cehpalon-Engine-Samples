using System.Net;
using System.Text.Json;
using Cehpalon.Engine.Tenancy;

// Test-only composition. Controls run serially, one protected dispatch at a time.
sealed class EmbeddedIndex : IRetrievalIndex
{
    private readonly QueryEmbedding embedding = new();
    private readonly QdrantIndex qdrant = new();
    private readonly Lazy<Dictionary<string, string[]>> policies = new(ReadPolicies);

    public int Calls => qdrant.Calls;
    public int Requests => embedding.Requests;
    public int SimulatedRequests => embedding.SimulatedRequests;
    public HttpMessageHandler? Simulation { get; set; }
    public Action? AfterEmbedding { get; set; }
    public Action? AfterSearch { get; set; }
    public Func<Hit[], Hit>? ReplaceLast { get; set; }

    public string ExpectedText(TenantId tenant, int localId) => policies.Value[tenant.Value][localId - 1];

    private static Dictionary<string, string[]> ReadPolicies()
    {
        var path = Environment.GetEnvironmentVariable("EMBED_POLICIES");
        if (path is null || !Path.IsPathFullyQualified(path) || new FileInfo(path).Length > 65536)
            throw new InvalidDataException("Expected a bounded fixture policy file.");
        using var document = JsonDocument.Parse(File.ReadAllBytes(path),
            new JsonDocumentOptions { AllowDuplicateProperties = false, MaxDepth = 3 });
        var result = new Dictionary<string, string[]>();
        foreach (var tenant in new[] { "A", "B" })
        {
            var entries = document.RootElement.GetProperty(tenant).EnumerateArray()
                .Select(item => item.GetString() ?? "").ToArray();
            if (entries.Length != 6 || entries.Any(string.IsNullOrWhiteSpace) || entries.Distinct().Count() != 6)
                throw new InvalidDataException("Expected six distinct policies per tenant.");
            result.Add(tenant, entries);
        }
        return result;
    }

    public async ValueTask<Hit[]> SearchAsync(TenantId tenant, string question, CancellationToken token)
    {
        var vector = await embedding.EmbedAsync(question, token, Simulation);
        AfterEmbedding?.Invoke();
        token.ThrowIfCancellationRequested();
        var hits = await qdrant.SearchVectorAsync(tenant, vector, token);
        AfterSearch?.Invoke();
        if (ReplaceLast is not null)
            hits[^1] = ReplaceLast(hits);
        return hits;
    }
}

// Injected in place of the network handler. Never contact the model for these controls.
sealed class SimulatedEmbedding(string failure) : HttpMessageHandler
{
    protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        if (failure == "embedding-timeout")
            throw new TaskCanceledException("Simulated timeout.");
        var values = failure switch
        {
            "wrong-dimension" => "1,0",
            // A valid JSON number outside the finite range of double.
            "nonfinite" => "1e999" + string.Concat(Enumerable.Repeat(",0", 1023)),
            _ => throw new InvalidOperationException("Unexpected fixture fault.")
        };
        return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new StringContent("{\"vector\":[" + values + "]}")
        });
    }
}
