using GrayMint.Authorization.OpenIdAuthentications;

namespace GrayMint.Authorization.Test.OpenIdAuthenticationTest.Helper;

// The tenants a test's service knows, by their issuers. A test adds and takes away as the service runs.
public sealed class TestTenantResolver : IOpenIdTenantResolver
{
    private readonly Dictionary<string, OpenIdTenant> _tenants = [];

    public static string GetIssuer(string name)
    {
        return $"https://{name}.tenants.test/";
    }

    public void Add(string name, string? issuer = null)
    {
        _tenants[issuer ?? GetIssuer(name)] = new OpenIdTenant { Name = $"tenant:{name}", UserEmailPrefix = $"{name} " };
    }

    public void Remove(string issuer)
    {
        _tenants.Remove(issuer);
    }

    public Task<OpenIdTenant?> Find(string providerName, string issuer, CancellationToken cancellationToken)
    {
        return Task.FromResult(_tenants.GetValueOrDefault(issuer));
    }
}
