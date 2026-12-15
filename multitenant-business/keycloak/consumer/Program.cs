using System.Text.Json;
using Cehpalon.Engine.Core;
using Cehpalon.Engine.Identity;
using Cehpalon.Engine.Tenancy;

try
{
    using var realm = new Realm();
    await using var authentication = new KeycloakAuthentication(realm);
    while (await Console.In.ReadLineAsync() is { } line)
    {
        try
        {
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(20));
            using var command = JsonDocument.Parse(line, new JsonDocumentOptions { AllowDuplicateProperties = false });
            var body = command.RootElement;
            switch (body.GetProperty("op").GetString())
            {
                case "publish":
                    await authentication.PublishAsync(body.GetProperty("kids"), deadline.Token);
                    Reply(new { ok = true });
                    break;
                case "call":
                    var token = body.GetProperty("token").GetString() ?? throw new InvalidDataException();
                    var tenant = new TenantId(body.GetProperty("tenant").GetString()!);
                    Reply(await CallAsync(authentication, token, tenant, deadline.Token));
                    break;
                case "stop":
                    Reply(new { ok = true });
                    return 0;
                default:
                    Reply(new { ok = false });
                    break;
            }
        }
        catch (Exception)
        {
            // A transport or fixture failure must not count as a successful denial.
            Reply(new { ok = false });
        }
    }
    return 0;
}
catch (Exception)
{
    Console.Error.WriteLine("Keycloak consumer setup failed.");
    return 1;
}

static void Reply(object value)
{
    Console.WriteLine(JsonSerializer.Serialize(value));
    Console.Out.Flush();
}

static async Task<object> CallAsync(KeycloakAuthentication authentication, string token, TenantId tenant,
    CancellationToken cancellation)
{
    var order = new Order(authentication.User);
    var registry = new TenantOperationRegistryBuilder()
        .Register<TenantId, bool>(Order.Read, Order.Read, Order.Kind, t => t, t => new(t, Order.Id), () => order)
        .Build();
    var (result, authenticated, sessions) = await authentication.DispatchAsync(token, cancellation, async identity =>
    {
        var security = new TenantSecurityServices(identity, new([authentication.User.Issuer], [Realm.Scheme]),
            order, order, TimeSpan.FromSeconds(15), order);
        return await new TenantOperationDispatcher(registry, security)
            .DispatchAsync<TenantId, bool>(Order.Read, tenant, new OperationContext("keycloak-fixture"), cancellation);
    });
    if (!result.IsSuccess && result.Error.Code != "access.denied") throw new InvalidOperationException();
    return new
    {
        ok = true,
        result = result.IsSuccess ? "success" : "denied",
        handlers = order.Entries,
        lookups = sessions.Lookups,
        active = sessions.Active,
        authenticated
    };
}

// Both tenants use the same resource ID. The controller provisions exactly one membership.
internal sealed class Order(PrincipalId user) : ITenantMembershipSource, IResourceScopeSource, ITenantAccessPolicy,
    ITenantOperationHandler<TenantId, bool>
{
    internal const string Read = "orders.inspect";
    internal const string Kind = "order";
    internal const string Id = "00000000-0000-0000-0000-000000000101";
    private static readonly TenantId Allowed = new("A");
    internal int Entries { get; private set; }

    public ValueTask<TenantMembershipSnapshot?> ResolveAsync(IdentitySnapshot identity, TenantId tenant,
        CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        return ValueTask.FromResult<TenantMembershipSnapshot?>(
            user.Equals(identity.Principal) && Allowed.Equals(tenant)
                ? new(user, Allowed, true, identity.NotBeforeUtc, identity.ExpiresAtUtc, "membership-v1") : null);
    }

    public ValueTask<ResourceScopeSnapshot?> ResolveAsync(TenantId tenant, string kind, string id,
        CancellationToken cancellationToken) =>
        ValueTask.FromResult<ResourceScopeSnapshot?>(tenant.Value is "A" or "B" && kind == Kind && id == Id
            ? new(tenant, kind, id, "order-v1") : null);

    public ValueTask<bool> IsAllowedAsync(TenantAccessRequest request, CancellationToken cancellationToken) =>
        ValueTask.FromResult(request.Identity.Principal.Equals(user) && request.Tenant.Equals(Allowed) &&
            request.OperationId == Read && request.Action == Read);

    public ValueTask<OperationResult<bool>> HandleAsync(TenantId requested, TenantOperationContext context,
        CancellationToken cancellationToken)
    {
        Entries++;
        cancellationToken.ThrowIfCancellationRequested();
        context.DemandAccess(requested, Kind, Id, Read);
        if (!requested.Equals(Allowed)) throw new InvalidOperationException();
        return ValueTask.FromResult(OperationResult<bool>.Success(true));
    }
}
