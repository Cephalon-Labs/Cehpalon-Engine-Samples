using System.Text.Json;
using Cehpalon.Engine.Core;
using Cehpalon.Engine.Identity;
using Cehpalon.Engine.Identity.AspNetCore;
using Cehpalon.Engine.Identity.JwtBearer;
using Cehpalon.Engine.Tenancy;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;

// Each command gets a fresh authentication scope. Only the trusted signing key ring persists.
try
{
    using var realm = new Realm();
    var profile = new JwtAuthenticationProfile(new JwtProfileSettings
    {
        Scheme = Realm.Scheme,
        Issuer = realm.User.Issuer,
        Audience = realm.Audience,
        Algorithm = "RS256",
        TokenType = "JWT",
        KeySource = JwtKeySource.RotatingKeyRing
    });
    using var ring = new JwtKeyRing(profile);
    var services = new ServiceCollection();
    services.AddLogging();
    services.AddAuthentication(profile.Scheme).AddCehpalonJwtBearerKeyRing(() => ring);
    services.Configure<JwtBearerOptions>(profile.Scheme, options =>
    {
        // The issuer uses the same JOSE type for multiple token kinds.
        options.Events.OnTokenValidated = ticket =>
        {
            bool HasSingleClaim(string name, string value) => ticket.Principal!.Claims
                .Where(claim => claim.Type == name).Select(claim => claim.Value).SequenceEqual([value]);
            if (!HasSingleClaim("typ", "Bearer") || !HasSingleClaim("azp", realm.Client))
                ticket.Fail("Unexpected token profile.");
            return Task.CompletedTask;
        };
    });
    await using var provider = services.BuildServiceProvider();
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
                    await realm.PublishAsync(ring, body.GetProperty("kids"), deadline.Token);
                    Reply(new { ok = true });
                    break;
                case "call":
                    var token = body.GetProperty("token").GetString() ?? throw new InvalidDataException();
                    var tenant = new TenantId(body.GetProperty("tenant").GetString()!);
                    Reply(await CallAsync(provider, realm, token, tenant, deadline.Token));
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

static async Task<object> CallAsync(ServiceProvider provider, Realm realm, string token, TenantId tenant,
    CancellationToken cancellation)
{
    await using var scope = provider.CreateAsyncScope();
    var http = new DefaultHttpContext { RequestServices = scope.ServiceProvider, RequestAborted = cancellation };
    http.Request.Headers.Authorization = "Bearer " + token;
    var authenticated = (await http.AuthenticateAsync(Realm.Scheme)).Succeeded;
    var source = new AspNetCoreJwtIdentitySource(new RequestContext(http), Realm.Scheme, null, "sid");
    var sessions = new SessionStatus(realm, token);
    var identity = new SessionValidatingIdentitySource(source, sessions, TimeSpan.FromSeconds(30));
    var order = new Order(realm.User);
    var security = new TenantSecurityServices(identity, new([realm.User.Issuer], [Realm.Scheme]), order, order,
        TimeSpan.FromSeconds(15), order);
    var registry = new TenantOperationRegistryBuilder()
        .Register<TenantId, bool>(Order.Read, Order.Read, Order.Kind, t => t, t => new(t, Order.Id), () => order)
        .Build();
    var result = await new TenantOperationDispatcher(registry, security)
        .DispatchAsync<TenantId, bool>(Order.Read, tenant, new OperationContext("keycloak-fixture"), cancellation);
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

internal sealed class RequestContext(HttpContext context) : IHttpContextAccessor
{
    public HttpContext? HttpContext { get; set; } = context;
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
