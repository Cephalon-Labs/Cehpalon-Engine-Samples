using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using Cehpalon.Engine.Identity;
using Cehpalon.Engine.Identity.JwtBearer;
using Microsoft.IdentityModel.Tokens;

// The fixture provisions the issuer and credentials out of band. Tokens never select endpoints.
internal sealed class Realm : IDisposable
{
    internal const string Scheme = "Keycloak";
    internal PrincipalId User { get; } = new(Required("KC_ISSUER"), Required("KC_SUBJECT"));
    internal string Audience { get; } = Required("KC_AUDIENCE");
    internal string Client { get; } = Required("KC_CLIENT");
    private readonly AuthenticationHeaderValue authorization;
    private readonly HttpClient http;

    internal Realm()
    {
        var issuer = new Uri(User.Issuer, UriKind.Absolute);
        var secret = Required("KC_SECRET");
        if (User.Issuer != $"https://127.0.0.1:{issuer.Port}/realms/cehpalon" ||
            Client != "cehpalon-client" || Audience != "cehpalon-api" || !secret.All(char.IsAsciiHexDigit))
            throw new InvalidDataException();
        authorization = new("Basic", Convert.ToBase64String(Encoding.ASCII.GetBytes($"{Audience}:{secret}")));
        // On Linux the controller supplies the test CA via SSL_CERT_FILE. Keep TLS verification on.
        http = new(new HttpClientHandler { AllowAutoRedirect = false, UseProxy = false, UseCookies = false })
        {
            BaseAddress = new Uri(User.Issuer + "/protocol/openid-connect/"),
            Timeout = TimeSpan.FromSeconds(10),
            MaxResponseContentBufferSize = 65536
        };
    }

    internal async Task PublishAsync(JwtKeyRing ring, JsonElement kids, CancellationToken cancellation)
    {
        if (kids.GetArrayLength() is < 1 or > 16) throw new InvalidDataException();
        var ids = kids.EnumerateArray().Select(id => id.GetString()).ToArray();
        if (ids.Any(string.IsNullOrWhiteSpace) || ids.Distinct(StringComparer.Ordinal).Count() != ids.Length)
            throw new InvalidDataException();
        var version = ring.Version;
        using var request = new HttpRequestMessage(HttpMethod.Get, "certs");
        using var response = await SendAsync(request, cancellation);
        var keys = response.RootElement.GetProperty("keys");
        var selected = new List<SecurityKey>();
        foreach (var id in ids)
        {
            var material = keys.EnumerateArray().Single(k => k.GetProperty("kid").GetString() == id);
            if (material.TryGetProperty("key_ops", out var operations) &&
                (operations.GetArrayLength() != 1 || operations[0].GetString() != "verify"))
                throw new InvalidDataException();
            var key = new JsonWebKey(material.GetRawText());
            if (key.Kid != id || key.Kty != "RSA" || key.Use != "sig" || key.Alg != "RS256" || key.HasPrivateKey)
                throw new InvalidDataException();
            selected.Add(key);
        }
        var now = DateTimeOffset.UtcNow;
        ring.Publish(version, selected, null, now, now.AddMinutes(3));
    }

    internal async Task<SessionStatusSnapshot?> IntrospectAsync(IdentitySnapshot identity, string token,
        CancellationToken cancellation)
    {
        using var request = new HttpRequestMessage(HttpMethod.Post, "token/introspect");
        request.Headers.Authorization = authorization;
        request.Content = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["token"] = token,
            ["token_type_hint"] = "access_token"
        });
        using var response = await SendAsync(request, cancellation);
        var status = response.RootElement;
        if (!status.GetProperty("active").GetBoolean()) return null;
        if (identity.AuthenticationScheme != Scheme || identity.SessionId is null ||
            identity.Principal.Issuer != User.Issuer ||
            status.GetProperty("iss").GetString() != identity.Principal.Issuer ||
            status.GetProperty("sub").GetString() != identity.Principal.Subject ||
            status.GetProperty("sid").GetString() != identity.SessionId ||
            status.GetProperty("client_id").GetString() != Client ||
            !MatchesAudience(status.GetProperty("aud"))) throw new InvalidDataException();
        var expires = DateTimeOffset.FromUnixTimeSeconds(status.GetProperty("exp").GetInt64());
        var now = DateTimeOffset.UtcNow;
        if (now >= expires || expires != identity.ExpiresAtUtc) throw new InvalidDataException();
        return new(identity.Principal, Scheme, identity.SessionId, true, now, expires);
    }

    private bool MatchesAudience(JsonElement audience) => audience.ValueKind == JsonValueKind.Array
        ? audience.EnumerateArray().Any(a => a.GetString() == Audience)
        : audience.GetString() == Audience;

    private async Task<JsonDocument> SendAsync(HttpRequestMessage request, CancellationToken cancellation)
    {
        using var response = await http.SendAsync(request, cancellation);
        response.EnsureSuccessStatusCode();
        return JsonDocument.Parse(await response.Content.ReadAsByteArrayAsync(cancellation),
            new JsonDocumentOptions { AllowDuplicateProperties = false, MaxDepth = 12 });
    }

    private static string Required(string name) =>
        Environment.GetEnvironmentVariable(name) is { Length: > 0 } value ? value : throw new InvalidDataException();

    public void Dispose() => http.Dispose();
}

internal sealed class SessionStatus(Realm realm, string token) : IIdentitySessionStatusSource
{
    internal int Lookups { get; private set; }
    internal bool? Active { get; private set; }
    internal IdentitySnapshot? ObservedIdentity { get; private set; }

    public async ValueTask<SessionStatusSnapshot?> ResolveAsync(IdentitySnapshot identity,
        CancellationToken cancellationToken)
    {
        Lookups++;
        var status = await realm.IntrospectAsync(identity, token, cancellationToken);
        ObservedIdentity = identity;
        Active = status is not null;
        return status;
    }
}
