using System.Net;
using System.Text;
using System.Text.Json;

// A narrow query-only client. The loopback fixture owns the template, tokenizer and model.
sealed class QueryEmbedding
{
    public int Requests { get; private set; }
    public int SimulatedRequests { get; private set; }

    public async ValueTask<double[]> EmbedAsync(string question, CancellationToken token,
        HttpMessageHandler? simulation = null)
    {
        token.ThrowIfCancellationRequested();
        var endpoint = Environment.GetEnvironmentVariable("EMBED_URL");
        var key = Environment.GetEnvironmentVariable("EMBED_KEY");
        if (!Uri.TryCreate(endpoint, UriKind.Absolute, out var uri) || uri.Port <= 0 ||
            endpoint != $"http://127.0.0.1:{uri.Port}" || string.IsNullOrWhiteSpace(key))
            throw new InvalidOperationException("Invalid embedding fixture configuration.");

        using var client = new HttpClient(simulation ?? new SocketsHttpHandler
        {
            AllowAutoRedirect = false,
            UseProxy = false,
            UseCookies = false
        })
        {
            BaseAddress = uri,
            Timeout = TimeSpan.FromSeconds(30),
            MaxResponseContentBufferSize = 64 * 1024
        };
        if (simulation is null)
            client.DefaultRequestHeaders.Add("api-key", key);

        using var content = new StringContent(JsonSerializer.Serialize(new { question }), Encoding.UTF8, "application/json");
        token.ThrowIfCancellationRequested();
        if (simulation is null) Requests++;
        else SimulatedRequests++;
        try
        {
            using var response = await client.PostAsync("/v1/query", content, token);
            if (response.StatusCode == HttpStatusCode.RequestEntityTooLarge)
                throw new QueryTooLongException();
            response.EnsureSuccessStatusCode();
            using var document = JsonDocument.Parse(await response.Content.ReadAsByteArrayAsync(token),
                new JsonDocumentOptions { AllowDuplicateProperties = false, MaxDepth = 4 });
            var data = document.RootElement.GetProperty("vector");
            if (data.GetArrayLength() != 1024)
                throw new InvalidDataException("Unexpected vector dimension.");
            var vector = data.EnumerateArray().Select(element => element.GetDouble()).ToArray();
            if (!vector.All(double.IsFinite) || Math.Abs(vector.Sum(x => x * x) - 1) > 1e-5)
                throw new InvalidDataException("Expected a finite unit vector.");
            return vector;
        }
        catch (OperationCanceledException) when (!token.IsCancellationRequested)
        {
            throw new TimeoutException("Embedding request timed out.");
        }
    }
}

sealed class QueryTooLongException : Exception;
