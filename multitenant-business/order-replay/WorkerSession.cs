using Cehpalon.Engine.Core;
using Cehpalon.Engine.Identity;
using Cehpalon.Engine.Tenancy;
using static Business.OrderReplay.ReplayFixture;

namespace Business.OrderReplay;

// The phase selects a trusted membership and either a live login or the original synthetic control.
internal sealed class WorkerSession(TenantId allowed, LiveWorker? live) : IIdentitySessionStatusSource
{
    internal string Id { get; } = Guid.NewGuid().ToString("N");
    private bool active = true;
    private int lookups;
    private int handlerEntries;

    public ValueTask<SessionStatusSnapshot?> ResolveAsync(IdentitySnapshot identity, CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        lookups++;
        var now = DateTimeOffset.UtcNow;
        return ValueTask.FromResult<SessionStatusSnapshot?>(new(new("fixture", allowed.Value), "fixture", Id,
            active, now.AddMinutes(-1), now.AddMinutes(1)));
    }

    private async Task<OperationResult<T>> RunAsync<T>(TenantId requested, string operation,
        Func<TenantOperationContext, CancellationToken, Task<T>> execute, CancellationToken token, bool expectActive)
    {
        if (live is not null)
            return await live.DispatchAsync(allowed, requested, operation, execute, token, expectActive);
        var before = lookups;
        var result = await DispatchAsync(allowed, requested, operation, execute, token, this);
        Require(lookups == before + 1, "Each dispatch must resolve the worker session once.");
        return result;
    }

    internal async Task<Ledger> InspectAsync(ReplayStore store, CancellationToken token)
    {
        var inspected = await RunAsync(allowed, Inspect, store.InspectAsync, token, expectActive: true);
        Require(inspected.IsSuccess, "Expected an authorized worker inspection.");
        return inspected.Value;
    }

    private Task<OperationResult<bool>> ReserveAsync(ReplayStore store, Envelope message, CancellationToken token,
        bool expectActive) =>
        RunAsync(new TenantId(message.Tenant), Reserve, (context, ct) =>
        {
            handlerEntries++;
            return store.ApplyAsync(context, message, ct);
        }, token, expectActive);

    internal async Task<bool> ApplyAsync(ReplayStore store, Envelope message, CancellationToken token)
    {
        var before = handlerEntries;
        var result = await ReserveAsync(store, message, token, expectActive: true);
        Require(result.IsSuccess && handlerEntries == before + 1, "Expected one authorized reserve handler entry.");
        return result.Value;
    }

    internal async Task VerifyDenialAsync(ReplayStore store, Envelope message, bool revoke, CancellationToken token)
    {
        // Prove the login works on its own tenant before changing only the requested tenant or session status.
        var own = await InspectAsync(store, token);
        var expected = revoke ? new Ledger(10, "pending", 0, 1, 0, 0) : new Ledger(20, "pending", 0, 0, 0, 0);
        Require(own == expected, "Expected an active login and pending order.");
        Require(allowed.Equals(new TenantId(message.Tenant)) == revoke, "Unexpected denial fixture tenant.");
        if (revoke)
        {
            if (live is not null) await LiveWorker.WaitForRevocationAsync(token);
            else active = false;
        }
        var opens = store.OpenAttempts;
        var denied = await ReserveAsync(store, message, token, expectActive: !revoke);
        Require(!denied.IsSuccess && denied.Error.Code == "access.denied" && handlerEntries == 0 &&
            store.OpenAttempts == opens, "Denied reservation entered the handler or opened a store transaction.");
    }
}
