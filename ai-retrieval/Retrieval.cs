using Cehpalon.Engine.Core;
using Cehpalon.Engine.Tenancy;

sealed record Search(string Question);
sealed record Passage(string Text, string Citation);
sealed record Hit(TenantId Tenant, int Id, string Text, string Citation);

interface IRetrievalIndex
{
    int Calls { get; }
    ValueTask<Hit[]> SearchAsync(TenantId tenant, string question, CancellationToken token);
}

sealed class RetrievalHandler(IRetrievalIndex index, Func<TenantOperationContext, TenantId?> filter,
    Func<TenantId, int, string> expectedText)
    : ITenantOperationHandler<Search, Passage[]>
{
    public async ValueTask<OperationResult<Passage[]>> HandleAsync(Search request, TenantOperationContext context,
        CancellationToken token)
    {
        var tenant = filter(context) ?? throw new TenantAccessDeniedException();
        context.DemandAccess(tenant, "collection", "policies", "search");
        var hits = await index.SearchAsync(tenant, request.Question, token);
        token.ThrowIfCancellationRequested();
        // Validate the whole batch before projecting text or citations. Local IDs repeat across tenants.
        var ids = new HashSet<int>();
        if (hits.Length != 5)
            throw new TenantAccessDeniedException();
        foreach (var hit in hits)
        {
            context.DemandAccess(hit.Tenant, "collection", "policies", "search");
            if (hit.Id is < 1 or > 6 || !ids.Add(hit.Id) || hit.Text != expectedText(tenant, hit.Id) ||
                hit.Citation != $"{tenant.Value}/{hit.Id}")
                throw new TenantAccessDeniedException();
        }

        token.ThrowIfCancellationRequested();
        return OperationResult<Passage[]>.Success(hits.Select(hit => new Passage(hit.Text, hit.Citation)).ToArray());
    }
}

enum Fault { None, ForeignChunk, ForeignCitation }

sealed class ScriptedIndex(TenantId a, TenantId b) : IRetrievalIndex
{
    private sealed record Chunk(TenantId Tenant, int Id, string Text, float[] Vector);
    public const string Question = "What is the leave policy?";
    private readonly Chunk[] chunks = [.. Seed(a, 1), .. Seed(b, 0)];
    public Fault Inject { get; set; }
    public int Calls { get; private set; }
    public List<TenantId> Scored { get; } = [];

    public ValueTask<Hit[]> SearchAsync(TenantId tenant, string question, CancellationToken token)
    {
        Calls++;
        Scored.Clear();
        var query = question == Question ? Vector(0) : throw new InvalidOperationException("Unexpected fixture query.");
        var hits = chunks.Where(chunk => chunk.Tenant.Equals(tenant))
            .OrderByDescending(chunk => Score(chunk, query, token))
            .ThenBy(chunk => chunk.Id)
            .Take(5)
            .Select(chunk => new Hit(chunk.Tenant, chunk.Id, chunk.Text, $"{chunk.Tenant.Value}/{chunk.Id}"))
            .ToArray();

        if (Inject != Fault.None)
        {
            var other = chunks.Single(chunk => !chunk.Tenant.Equals(tenant) && chunk.Id == hits[^1].Id);
            hits[^1] = Inject == Fault.ForeignChunk ? hits[^1] with { Tenant = other.Tenant, Text = other.Text }
                : hits[^1] with { Citation = $"{other.Tenant.Value}/{other.Id}" };
        }
        return ValueTask.FromResult(hits);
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
