using Cehpalon.Engine.Core;
using Cehpalon.Engine.Tenancy;

sealed record Search(string Question);
sealed record Passage(string Text, string Citation);
sealed record Chunk(TenantId Tenant, int Id, string Text, float[] Vector);
sealed record Hit(Chunk Chunk, TenantId CitationTenant);

sealed class RetrievalHandler(ScriptedIndex index, Func<TenantOperationContext, TenantId?> filter)
    : ITenantOperationHandler<Search, Passage[]>
{
    public ValueTask<OperationResult<Passage[]>> HandleAsync(Search request, TenantOperationContext context,
        CancellationToken token)
    {
        var tenant = filter(context) ?? throw new TenantAccessDeniedException();
        context.DemandAccess(tenant, "collection", "policies", "search");
        var hits = index.Search(tenant, request.Question, token);
        // Validate the whole batch before projecting text or citations. Local IDs repeat across tenants.
        foreach (var hit in hits)
        {
            context.DemandAccess(hit.Chunk.Tenant, "collection", "policies", "search");
            context.DemandAccess(hit.CitationTenant, "collection", "policies", "search");
        }

        var passages = hits.Select(hit => new Passage(hit.Chunk.Text, $"{hit.CitationTenant.Value}/{hit.Chunk.Id}")).ToArray();
        return ValueTask.FromResult(OperationResult<Passage[]>.Success(passages));
    }
}

enum Fault { None, ForeignChunk, ForeignCitation }

sealed class ScriptedIndex(TenantId a, TenantId b)
{
    public const string Question = "What is the leave policy?";
    private readonly Chunk[] chunks = [.. Seed(a, 1), .. Seed(b, 0)];
    public Fault Inject { get; set; }
    public int Calls { get; private set; }
    public List<TenantId> Scored { get; } = [];

    public Hit[] Search(TenantId tenant, string question, CancellationToken token)
    {
        Calls++;
        var query = question == Question ? Vector(0) : throw new InvalidOperationException("Unexpected fixture query.");
        var hits = chunks.Where(chunk => chunk.Tenant.Equals(tenant))
            .OrderByDescending(chunk => Score(chunk, query, token))
            .ThenBy(chunk => chunk.Id)
            .Take(5)
            .Select(chunk => new Hit(chunk, chunk.Tenant))
            .ToArray();

        if (Inject != Fault.None)
        {
            var other = chunks.Single(chunk => !chunk.Tenant.Equals(tenant) && chunk.Id == hits[^1].Chunk.Id);
            hits[^1] = Inject == Fault.ForeignChunk ? hits[^1] with { Chunk = other }
                : hits[^1] with { CitationTenant = other.Tenant };
        }
        return hits;
    }

    private double Score(Chunk chunk, float[] query, CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        Scored.Add(chunk.Tenant);
        double dot = 0, x = 0, y = 0;
        for (var i = 0; i < query.Length; i++)
        {
            dot += chunk.Vector[i] * query[i];
            x += chunk.Vector[i] * chunk.Vector[i];
            y += query[i] * query[i];
        }
        return dot / Math.Sqrt(x * y);
    }

    // Reverse insertion exercises the tie break. Every B chunk outranks every A chunk globally.
    private static IEnumerable<Chunk> Seed(TenantId tenant, int slope)
        => Enumerable.Range(1, 6).Reverse().Select(id =>
            new Chunk(tenant, id, $"policy-{tenant.Value}-{id}", Vector(slope * Math.Max(1, 6 - id))));

    private static float[] Vector(int second)
    {
        var vector = new float[1024];
        vector[0] = 1;
        vector[1] = second;
        return vector;
    }
}
