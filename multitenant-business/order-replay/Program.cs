using System.Diagnostics.CodeAnalysis;
using System.Reflection;
using Business.OrderReplay;
using Npgsql;
using RabbitMQ.Client;
using static Business.OrderReplay.ReplayFixture;

if (args.Length != 1 || args[0] is not ("create" or "live-api" or "retry-api" or "retry-api-loss" or
    "publish-confirm-only" or "publish" or
    "worker-wrong-tenant" or "worker-revoked" or "worker-exit-after-redelivery" or
    "live-worker-wrong-tenant" or "live-worker-revoked" or "live-worker-exit-after-redelivery" or "live-worker-replay" or
    "worker-exit-after-commit" or "worker-replay" or "verify"))
{
    Console.Error.WriteLine("Expected the selected disposable order replay phase.");
    return 2;
}

try
{
    Require(Environment.Version == new Version(11, 0, 0), "Expected .NET runtime 11.0.0.");
    var api = args[0] is "live-api" or "retry-api" or "retry-api-loss";
    using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(api ? 150 : 60));
    var token = deadline.Token;
    if (api)
    {
        await using var database = OpenSource();
        await OrderApi.RunAsync(database, args[0], token);
        return 0;
    }
    var useLive = args[0].StartsWith("live-", StringComparison.Ordinal);
    var phase = useLive ? args[0]["live-".Length..] : args[0];
    using var realm = useLive ? new Realm() : null;
    await using var authentication = realm is null ? null : new KeycloakAuthentication(realm);
    var live = authentication is null ? null : await LiveWorker.ReadAsync(authentication, token);
    await using var source = OpenSource();
    var store = new ReplayStore(source);
    await store.VerifyRoleAsync(token);

    switch (phase)
    {
        case "create":
            await ScopedAsync(Alpha, Place, store.CreateAsync, token);
            Require(await ScopedAsync(Alpha, Inspect, store.InspectAsync, token) == new Ledger(10, "pending", 0, 1, 0, 0),
                "The order and unpublished event did not commit together.");
            Console.WriteLine("Order and outbox committed together.");
            break;

        case "publish-confirm-only":
        case "publish":
            var envelope = await ScopedAsync(Alpha, Publish, store.LoadUnpublishedAsync, token);
            await using (var connection = await ReplayBroker.OpenAsync(token))
            {
                await ReplayBroker.PublishConfirmedAsync(connection, envelope, token);
                if (phase == "publish-confirm-only")
                    ExitAtCheckpoint("Publisher confirm observed before outbox mark.", 76);

                await ScopedAsync(Alpha, Publish, (context, ct) => store.MarkPublishedAsync(context, envelope, ct), token);
                Console.WriteLine("Identical event confirmed and outbox marked.");
            }
            break;

        case "worker-wrong-tenant":
        case "worker-revoked":
            await using (var connection = await ReplayBroker.OpenAsync(token))
            await using (var channel = await connection.CreateChannelAsync(cancellationToken: token))
            {
                var revoke = phase == "worker-revoked";
                var worker = new WorkerSession(revoke ? Alpha : Beta, live);
                var delivery = await ReplayBroker.GetAsync(channel, token);
                Require(delivery.Redelivered == revoke, "Unexpected delivery history for the denied Worker.");
                await worker.VerifyDenialAsync(store, delivery.Event, revoke, token);
                await channel.BasicNackAsync(delivery.DeliveryTag, multiple: false, requeue: true, cancellationToken: token);
                Console.WriteLine(revoke
                    ? "Revoked session denied before handler and store. Delivery requeued."
                    : "Wrong tenant denied before handler and store. Delivery requeued.");
            }
            break;

        case "worker-exit-after-redelivery":
        case "worker-exit-after-commit":
            await using (var connection = await ReplayBroker.OpenAsync(token))
            await using (var channel = await connection.CreateChannelAsync(cancellationToken: token))
            {
                var delivery = await ReplayBroker.GetAsync(channel, token);
                var recovered = phase == "worker-exit-after-redelivery";
                Require(delivery.Redelivered == recovered, "Unexpected first authorized delivery history.");
                var worker = new WorkerSession(Alpha, live);
                Require(await worker.ApplyAsync(store, delivery.Event, token),
                    "The first Worker delivery did not apply the event.");
                var ledger = live is null ? await ScopedAsync(Alpha, Inspect, store.InspectAsync, token) :
                    await worker.InspectAsync(store, token);
                Require(ledger == new Ledger(8, "reserved", 1, 1, recovered ? 0 : 1, 1),
                    "The post-commit ledger did not show precisely one effect.");
                ExitAtCheckpoint("Worker commit acknowledged before delivery ACK.", 77);
            }
            break;

        case "worker-replay":
            await using (var connection = await ReplayBroker.OpenAsync(token))
            await using (var channel = await connection.CreateChannelAsync(cancellationToken: token))
            {
                var redelivered = 0;
                var worker = new WorkerSession(Alpha, live);
                for (var count = 0; count < 2; count++)
                {
                    var delivery = await ReplayBroker.GetAsync(channel, token);
                    Require(!await worker.ApplyAsync(store, delivery.Event, token),
                        "The replay applied another business effect.");
                    if (delivery.Redelivered) redelivered++;
                    await channel.BasicAckAsync(delivery.DeliveryTag, multiple: false, token);
                }
                Require(redelivered == 1, "Expected one redelivery and one initial delivery of the confirmed copy.");
                await ReplayBroker.VerifyEmptyAsync(channel, token);
                Console.WriteLine("Duplicate deliveries acknowledged: 1 redelivered and 1 initial; no second mutation.");
            }
            break;

        case "verify":
            Require(await ScopedAsync(Alpha, Inspect, store.InspectAsync, token) == new Ledger(8, "reserved", 1, 1, 1, 1),
                "The recovered ledger did not show precisely one tenant-A effect.");
            await store.VerifyBoundaryAsync(token);
            Require(await ScopedAsync(Beta, Inspect, store.InspectAsync, token) == new Ledger(20, "pending", 0, 0, 0, 0),
                "The unrelated tenant ledger changed.");
            await store.VerifyBoundaryAsync(token);
            var before = store.OpenAttempts;
            var denied = await DispatchAsync(Alpha, Beta, Inspect, store.InspectAsync, token);
            Require(!denied.IsSuccess && denied.Error.Code == "access.denied" && store.OpenAttempts == before,
                "The cross-tenant fixture call reached PostgreSQL.");
            ReplayBroker.VerifyGuard();
            await using (var connection = await ReplayBroker.OpenAsync(token))
            await using (var channel = await connection.CreateChannelAsync(cancellationToken: token))
                await ReplayBroker.VerifyEmptyAsync(channel, token);
            Console.WriteLine("Final order, stock, inbox and tenant isolation verified; queue empty.");
            break;
    }
    return 0;
}
catch (ProofFailure failure)
{
    Console.Error.WriteLine(failure.Message);
    return 1;
}
catch (Exception failure)
{
    Console.Error.WriteLine($"Order replay phase failed ({failure.GetType().Name}).");
    return 1;
}

static NpgsqlDataSource OpenSource()
{
    var client = typeof(NpgsqlDataSource).Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?
        .InformationalVersion.Split('+')[0];
    Require(client == "10.0.3", "Expected Npgsql 10.0.3.");
    var secret = Environment.GetEnvironmentVariable("CEPHALON_ORDER_REPLAY_POSTGRES");
    if (string.IsNullOrWhiteSpace(secret)) throw new ProofFailure("Expected an owned PostgreSQL connection.");
    var settings = new NpgsqlConnectionStringBuilder(secret);
    Require(settings.Host == "127.0.0.1" && settings.Database == "cephalon_replay_proof" &&
        settings.Username == "cephalon_replay_runtime", "Unexpected PostgreSQL fixture endpoint.");
    settings.Pooling = true;
    settings.MaxPoolSize = 1;
    settings.MinPoolSize = 0;
    settings.NoResetOnClose = false;
    settings.Multiplexing = false;
    settings.Enlist = false;
    return NpgsqlDataSource.Create(settings.ConnectionString);
}

[DoesNotReturn]
static void ExitAtCheckpoint(string receipt, int code)
{
    Console.WriteLine(receipt);
    Console.Out.Flush();
    Environment.Exit(code);
}
