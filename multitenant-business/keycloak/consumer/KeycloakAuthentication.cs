using System.Text.Json;
using Cehpalon.Engine.Identity;
using Cehpalon.Engine.Identity.AspNetCore;
using Cehpalon.Engine.Identity.JwtBearer;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;

// A process shares only its trusted issuer, signing keys and service registrations.
// Each dispatch authenticates in a new scope and makes its own session observation.
internal sealed class KeycloakAuthentication : IAsyncDisposable
{
    private readonly Realm realm;
    private readonly JwtKeyRing ring;
    private readonly ServiceProvider? provider;

    internal KeycloakAuthentication(Realm realm, IServiceCollection? hostServices = null)
    {
        this.realm = realm;
        var profile = new JwtAuthenticationProfile(new JwtProfileSettings
        {
            Scheme = Realm.Scheme,
            Issuer = realm.User.Issuer,
            Audience = realm.Audience,
            Algorithm = "RS256",
            TokenType = "JWT",
            KeySource = JwtKeySource.RotatingKeyRing
        });
        ring = new JwtKeyRing(profile);
        var services = hostServices ?? new ServiceCollection();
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
        // The API uses the host's own request scopes. Only the pipe consumers need a private container.
        if (hostServices is null) provider = services.BuildServiceProvider();
    }

    internal PrincipalId User => realm.User;

    internal Task PublishAsync(JsonElement kids, CancellationToken cancellation) =>
        realm.PublishAsync(ring, kids, cancellation);

    internal static IIdentitySource Identity(HttpContext http, SessionStatus sessions)
    {
        var source = new AspNetCoreJwtIdentitySource(new RequestContext(http), Realm.Scheme, null, "sid");
        return new SessionValidatingIdentitySource(source, sessions, TimeSpan.FromSeconds(30));
    }

    internal async Task<(T Result, bool Authenticated, SessionStatus Sessions)> DispatchAsync<T>(
        string token, CancellationToken cancellation, Func<IIdentitySource, Task<T>> dispatch)
    {
        if (provider is null) throw new InvalidOperationException("The host supplies the HTTP context.");
        await using var scope = provider.CreateAsyncScope();
        var http = new DefaultHttpContext { RequestServices = scope.ServiceProvider, RequestAborted = cancellation };
        http.Request.Headers.Authorization = "Bearer " + token;
        var authenticated = (await http.AuthenticateAsync(Realm.Scheme)).Succeeded;
        var sessions = new SessionStatus(realm, token);
        return (await dispatch(Identity(http, sessions)), authenticated, sessions);
    }

    public async ValueTask DisposeAsync()
    {
        try { if (provider is not null) await provider.DisposeAsync(); }
        finally { ring.Dispose(); }
    }

    private sealed class RequestContext(HttpContext context) : IHttpContextAccessor
    {
        public HttpContext? HttpContext { get; set; } = context;
    }
}
