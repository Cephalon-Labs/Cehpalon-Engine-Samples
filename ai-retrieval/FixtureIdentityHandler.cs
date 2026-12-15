using Cehpalon.Engine.Identity;
using Cehpalon.Engine.Tenancy;

// Test composition only. The request cannot grant membership or set the principal.
sealed class FixtureIdentityHandler(TenantId member)
    : IIdentitySource, ITenantMembershipSource, IResourceScopeSource, ITenantAccessPolicy
{
    public const string Issuer = "urn:retrieval:fixture";
    private readonly PrincipalId principal = new(Issuer, "member-" + member.Value);
    private readonly DateTimeOffset now = DateTimeOffset.UtcNow;
    public bool SignedIn { get; set; } = true;
    public bool Active { get; set; } = true;
    public bool AllowSearch { get; set; } = true;

    public ValueTask<IdentitySnapshot?> ResolveAsync(CancellationToken token)
        => ValueTask.FromResult<IdentitySnapshot?>(SignedIn
            ? new(principal, "fixture", now.AddMinutes(-1), now.AddMinutes(10))
            : null);

    public ValueTask<TenantMembershipSnapshot?> ResolveAsync(IdentitySnapshot identity, TenantId tenant,
        CancellationToken token)
        => ValueTask.FromResult<TenantMembershipSnapshot?>(tenant.Equals(member) && identity.Principal.Equals(principal)
            ? new(principal, member, Active, now.AddMinutes(-1), now.AddMinutes(10), "m1")
            : null);

    public ValueTask<ResourceScopeSnapshot?> ResolveAsync(TenantId tenant, string kind, string id, CancellationToken token)
        => ValueTask.FromResult<ResourceScopeSnapshot?>(kind == "collection" && id == "policies"
            ? new(tenant, kind, id, "r1")
            : null);

    public ValueTask<bool> IsAllowedAsync(TenantAccessRequest request, CancellationToken token)
        => ValueTask.FromResult(AllowSearch && request.Tenant.Equals(member) && request.Action == "search");
}
