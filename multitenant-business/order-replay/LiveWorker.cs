using System.Text.Json;
using Cehpalon.Engine.Core;
using Cehpalon.Engine.Tenancy;
using static Business.OrderReplay.ReplayFixture;

namespace Business.OrderReplay;

// One controller-supplied login per worker process. No message field supplies a credential or membership.
internal sealed class LiveWorker
{
    private readonly KeycloakAuthentication authentication;
    private readonly string bearer;
    private string? observedSession;

    private LiveWorker(KeycloakAuthentication authentication, string bearer) =>
        (this.authentication, this.bearer) = (authentication, bearer);

    internal static async Task<LiveWorker> ReadAsync(KeycloakAuthentication authentication, CancellationToken token)
    {
        using var input = JsonDocument.Parse(await ReadLineAsync(token),
            new JsonDocumentOptions { AllowDuplicateProperties = false, MaxDepth = 2 });
        var root = input.RootElement;
        var bearer = root.GetProperty("token").GetString();
        var kid = root.GetProperty("kid").GetString();
        if (root.EnumerateObject().Count() != 2 || string.IsNullOrWhiteSpace(bearer) || bearer.Length > 65536 ||
            string.IsNullOrWhiteSpace(kid) || kid.Length > 128) throw new InvalidDataException();
        await authentication.PublishAsync(JsonSerializer.SerializeToElement(new[] { kid }), token);
        return new(authentication, bearer);
    }

    internal static async Task WaitForRevocationAsync(CancellationToken token)
    {
        Receipt("REVOKE_READY");
        Require(await ReadLineAsync(token) == "REVOKED", "Expected session revocation confirmation.");
    }

    // Console.In can perform a blocking read even with ReadLineAsync. Bound the wait independently.
    private static async Task<string> ReadLineAsync(CancellationToken token) =>
        await Task.Run(Console.ReadLine, token).WaitAsync(TimeSpan.FromSeconds(20), token) ??
            throw new EndOfStreamException();

    private static void Receipt(string line)
    {
        Console.WriteLine(line);
        Console.Out.Flush();
    }

    internal async Task<OperationResult<T>> DispatchAsync<T>(TenantId allowed, TenantId requested, string operation,
        Func<TenantOperationContext, CancellationToken, Task<T>> execute, CancellationToken token, bool expectActive)
    {
        var (result, authenticated, sessions) = await authentication.DispatchAsync(bearer, token, identity =>
            DispatchWithIdentityAsync(allowed, requested, operation, execute, token, identity, authentication.User,
                Realm.Scheme, expectedMembershipReads: expectActive ? 1 : 0));
        var login = sessions.ObservedIdentity ?? throw new ProofFailure("Missing authenticated worker identity.");
        Require(authenticated && sessions.Lookups == 1 && sessions.Active == expectActive &&
            login.SessionId is not null && login.Principal.Equals(authentication.User) &&
            login.AuthenticationScheme == Realm.Scheme && login.ExpiresAtUtc > DateTimeOffset.UtcNow.AddSeconds(5),
            "Expected one matching session observation with a valid worker JWT.");
        observedSession ??= login.SessionId;
        Require(observedSession == login.SessionId, "Worker session changed between dispatches.");
        Receipt(sessions.Active is true ? "SESSION_ACTIVE" : "SESSION_INACTIVE");
        return result;
    }
}
