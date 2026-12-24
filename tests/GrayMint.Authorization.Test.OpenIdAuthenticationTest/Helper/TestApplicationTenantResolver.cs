using GrayMint.Authorization.OpenIdAuthentications;

namespace GrayMint.Authorization.Test.OpenIdAuthenticationTest.Helper;

// The tenants that applications of a test's providers are, by their client ids. A test adds and takes away as the service runs.
public sealed class TestApplicationTenantResolver : IOpenIdApplicationTenantResolver
{
    private readonly Dictionary<string, OpenIdTenant> _tenants = [];

    // the client id that the service answers for alone, as one does that knows the request's site; null for all of them
    public string? OnlyClientId { get; set; }

    public void Add(string clientId, string? name = null)
    {
        _tenants[clientId] = new OpenIdTenant { Name = $"site:{name ?? clientId}", UserEmailPrefix = $"{name ?? clientId} " };
    }

    public void Remove(string clientId)
    {
        _tenants.Remove(clientId);
    }

    public Task<OpenIdTenant?> Find(string providerName, string clientId, CancellationToken cancellationToken)
    {
        return Task.FromResult(OnlyClientId == null || OnlyClientId == clientId ? _tenants.GetValueOrDefault(clientId) : null);
    }
}
