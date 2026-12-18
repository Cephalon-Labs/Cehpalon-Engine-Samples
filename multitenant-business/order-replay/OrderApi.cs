using System.Net;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Cehpalon.Engine.Identity;
using Cehpalon.Engine.Tenancy;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Npgsql;
using static Business.OrderReplay.ReplayFixture;

namespace Business.OrderReplay;

// The only command in this fixture places the fixed order. The route selects a target, never a membership.
internal static class OrderApi
{
    internal static async Task RunAsync(NpgsqlDataSource database, string phase, CancellationToken deadline)
    {
        using var realm = new Realm();
        var second = phase == "live-api" ? null : new PrincipalId(realm.User.Issuer, Required("KC_SECOND_SUBJECT"));
        Require(!realm.User.Equals(second), "Expected independent API subjects.");
        using var certificate = X509Certificate2.CreateFromPemFile(Required("ORDER_API_CERT"), Required("ORDER_API_KEY"));
        var builder = WebApplication.CreateSlimBuilder(new WebApplicationOptions { EnvironmentName = Environments.Production });
        builder.Configuration.Sources.Clear();
        builder.Logging.ClearProviders();
        builder.WebHost.ConfigureKestrel(server =>
        {
            server.AddServerHeader = false;
            server.Listen(IPAddress.Loopback, 0, endpoint => endpoint.UseHttps(certificate));
        });
        await using var authentication = new KeycloakAuthentication(realm, builder.Services);
        await authentication.PublishAsync(JsonSerializer.SerializeToElement(new[] { Required("KC_KID") }), deadline);
        await new ReplayStore(database).VerifyRoleAsync(deadline);

        await using var app = builder.Build();
        app.Run(http => HandleAsync(http, realm, database, second, phase == "retry-api-loss", deadline));
        await app.StartAsync(deadline);
        try
        {
            var address = new Uri(app.Urls.Single());
            Require(address.Scheme == "https" && address.Host == "127.0.0.1" && address.Port > 0,
                "Expected one loopback TLS endpoint.");
            Receipt($"READY {address.Port}");
            Require(await Task.Run(Console.ReadLine, deadline).WaitAsync(deadline) == "STOP", "Expected API stop signal.");
        }
        finally
        {
            using var shutdown = new CancellationTokenSource(TimeSpan.FromSeconds(10));
            await app.StopAsync(shutdown.Token);
        }
    }

    private static async Task HandleAsync(HttpContext http, Realm realm, NpgsqlDataSource database,
        PrincipalId? second, bool loseResponse, CancellationToken deadline)
    {
        // Per-request counters exclude the independent runtime role preflight.
        var store = new ReplayStore(database);
        var handlers = 0;
        var authenticated = false;
        SessionStatus? sessions = null;
        Placement? outcome = null;
        using var lifetime = CancellationTokenSource.CreateLinkedTokenSource(http.RequestAborted, deadline);
        var token = lifetime.Token;

        async Task<int> PlaceAsync()
        {
            var target = http.Request.Path.Value switch
            {
                "/tenants/A/orders" => Alpha,
                "/tenants/B/orders" => Beta,
                _ => null
            };
            if (target is null) return StatusCodes.Status404NotFound;
            if (!HttpMethods.IsPost(http.Request.Method)) return StatusCodes.Status405MethodNotAllowed;
            if ((second is null && http.Request.ContentLength is > 0) || http.Request.Headers.ContainsKey("Transfer-Encoding") ||
                http.Request.QueryString.HasValue) return StatusCodes.Status400BadRequest;

            var authorization = http.Request.Headers.Authorization;
            const string prefix = "Bearer ";
            if (authorization.Count != 1 || authorization[0] is not { } header ||
                !header.StartsWith(prefix, StringComparison.OrdinalIgnoreCase)) return StatusCodes.Status401Unauthorized;
            authenticated = (await http.AuthenticateAsync(Realm.Scheme)).Succeeded;
            if (!authenticated) return StatusCodes.Status401Unauthorized;

            sessions = new SessionStatus(realm, header[prefix.Length..].Trim());
            var identity = KeycloakAuthentication.Identity(http, sessions);
            if (second is not null)
            {
                var quantity = await ReadQuantityAsync(http.Request, token);
                if (quantity is null) return StatusCodes.Status400BadRequest;
                // Each route has exactly one principal provisioned by the controller. The checked
                // membership source still compares the authenticated principal with this binding.
                var member = target.Equals(Alpha) ? realm.User : second;
                var placed = await DispatchWithIdentityAsync(target, target, Place, (context, ct) =>
                {
                    handlers++;
                    return store.PlaceOrderAsync(context, quantity.Value, ct);
                }, token, identity, member, Realm.Scheme);
                if (!placed.IsSuccess)
                    return placed.Error.Code == "access.denied" ? StatusCodes.Status403Forbidden : StatusCodes.Status500InternalServerError;
                outcome = placed.Value;
                if (loseResponse && outcome == Placement.Created)
                {
                    Receipt("COMMITTED");
                    Environment.Exit(78);
                }
                return outcome == Placement.Conflict ? StatusCodes.Status409Conflict : StatusCodes.Status201Created;
            }
            var result = await DispatchWithIdentityAsync(Alpha, target, Place, (context, ct) =>
            {
                handlers++;
                return store.CreateAsync(context, ct);
            }, token, identity, realm.User, Realm.Scheme);
            if (result.IsSuccess && result.Value) return StatusCodes.Status201Created;
            if (!result.IsSuccess && result.Error.Code == "access.denied") return StatusCodes.Status403Forbidden;
            return StatusCodes.Status500InternalServerError;
        }

        int status;
        try
        {
            status = await PlaceAsync();
        }
        catch (OperationCanceledException) when (token.IsCancellationRequested)
        {
            http.Abort();
            return;
        }
        catch (Exception failure) when (sessions is { Lookups: 1, Active: null } &&
            failure is HttpRequestException or OperationCanceledException or InvalidDataException or JsonException)
        {
            // A failed provider lookup is distinct from Keycloak returning active=false.
            status = StatusCodes.Status503ServiceUnavailable;
        }
        catch (Exception)
        {
            status = StatusCodes.Status500InternalServerError;
        }
        if (status == StatusCodes.Status401Unauthorized) http.Response.Headers.WWWAuthenticate = "Bearer";
        http.Response.StatusCode = status;
        if (second is not null && status == StatusCodes.Status201Created)
        {
            http.Response.Headers["Idempotency-Key"] = OrderKey;
            http.Response.Headers.Location = $"{http.Request.Path.Value}/{OrderKey}";
        }
        http.Response.ContentLength = 0;
        var observation = new
        {
            status,
            authenticated,
            lookups = sessions?.Lookups ?? 0,
            active = sessions?.Active,
            handlers,
            opens = store.OpenAttempts
        };
        Receipt(second is null ? JsonSerializer.Serialize(observation) :
            JsonSerializer.Serialize(new { observation, outcome = outcome?.ToString() }));
    }

    private static async Task<int?> ReadQuantityAsync(HttpRequest request, CancellationToken token)
    {
        var keys = request.Headers["Idempotency-Key"];
        if (keys.Count != 1 || keys[0] != OrderKey || request.ContentType != "application/json" ||
            request.ContentLength is not (>= 1 and <= 64)) return null;
        var bytes = new byte[(int)request.ContentLength.Value];
        await request.Body.ReadExactlyAsync(bytes, token);
        try
        {
            using var body = JsonDocument.Parse(bytes, new JsonDocumentOptions { MaxDepth = 2, AllowDuplicateProperties = false });
            var root = body.RootElement;
            if (root.ValueKind != JsonValueKind.Object || root.EnumerateObject().Count() != 1 ||
                !root.TryGetProperty("quantity", out var quantity) || quantity.ValueKind != JsonValueKind.Number ||
                !quantity.TryGetInt32(out var value) || value <= 0) return null;
            return value;
        }
        catch (JsonException)
        {
            return null;
        }
    }

    private static string Required(string key) =>
        Environment.GetEnvironmentVariable(key) is { Length: > 0 } value ? value : throw new InvalidDataException();

    private static void Receipt(string line)
    {
        Console.WriteLine(line);
        Console.Out.Flush();
    }
}
