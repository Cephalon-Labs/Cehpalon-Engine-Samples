using System.Text;
using System.Text.Json;
using Cehpalon.Engine.Tenancy;

sealed class QdrantIndex : IRetrievalIndex
{
    public int Calls { get; private set; }

    public ValueTask<Hit[]> SearchAsync(TenantId tenant, string question, CancellationToken token)
    {
        if (question != ScriptedIndex.Question)
            throw new InvalidOperationException("Unexpected fixture query.");
        var vector = new double[1024];
        vector[0] = 1;
        return SearchVectorAsync(tenant, vector, token);
    }

    public async ValueTask<Hit[]> SearchVectorAsync(TenantId tenant, double[] vector, CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        var endpoint = Environment.GetEnvironmentVariable("QDRANT_URL");
        var key = Environment.GetEnvironmentVariable("QDRANT_KEY");
        if (!Uri.TryCreate(endpoint, UriKind.Absolute, out var uri) || uri.Port <= 0 ||
            endpoint != $"http://127.0.0.1:{uri.Port}" || string.IsNullOrWhiteSpace(key) ||
            tenant.Value is not ("A" or "B"))
            throw new InvalidOperationException("Invalid fixture configuration.");

        // Each search attempt sends one request without retries.
        using var client = new HttpClient(new SocketsHttpHandler
        {
            AllowAutoRedirect = false,
            UseProxy = false
        })
        {
            BaseAddress = uri,
            Timeout = TimeSpan.FromSeconds(10),
            MaxResponseContentBufferSize = 64 * 1024
        };
        client.DefaultRequestHeaders.Add("api-key", key);
        var body = new
        {
            query = vector,
            @using = "policy_v1",
            filter = new { must = new[] { new { key = "tenant", match = new { value = tenant.Value } } } },
            @params = new { exact = true },
            limit = 5,
            with_payload = true,
            with_vector = false
        };
        using var content = new StringContent(JsonSerializer.Serialize(body), Encoding.UTF8, "application/json");
        token.ThrowIfCancellationRequested();
        Calls++;
        using var response = await client.PostAsync("/collections/policies/points/query", content, token);
        response.EnsureSuccessStatusCode();
        using var document = JsonDocument.Parse(await response.Content.ReadAsByteArrayAsync(token),
            new JsonDocumentOptions { AllowDuplicateProperties = false, MaxDepth = 12 });
        var root = document.RootElement;
        if (root.GetProperty("status").GetString() != "ok")
            throw new InvalidDataException("Qdrant did not confirm success.");

        // Require provider score order. Only reorder ties, whose provider order is unspecified.
        var points = root.GetProperty("result").GetProperty("points");
        var ranked = new List<(double Score, Hit Hit)>(5);
        foreach (var point in points.EnumerateArray())
        {
            var payload = point.GetProperty("payload");
            var id = payload.GetProperty("chunk_id").GetInt32();
            var score = point.GetProperty("score").GetDouble();
            if (payload.GetProperty("tenant").GetString() != tenant.Value ||
                point.GetProperty("id").GetInt32() != (tenant.Value == "A" ? id : id + 6) ||
                !double.IsFinite(score) || (ranked.Count > 0 && score > ranked[^1].Score))
                throw new InvalidDataException("Unexpected point identity or rank.");
            ranked.Add((score, new Hit(tenant, id, payload.GetProperty("text").GetString() ?? "",
                payload.GetProperty("citation").GetString() ?? "")));
        }
        return ranked.OrderByDescending(row => row.Score).ThenBy(row => row.Hit.Id).Select(row => row.Hit).ToArray();
    }
}
