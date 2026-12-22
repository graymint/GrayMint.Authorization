namespace GrayMint.Authorization.OpenIdAuthentications;

// Finds the tenants of the providers that have some (OpenIdProviderOptions.HasTenants), which come and go while the service runs.
// The service registers one, as a singleton. It is asked at each request, and answers from what it keeps.
public interface IOpenIdTenantResolver
{
    // null for an issuer that is no tenant's of the provider
    Task<OpenIdTenant?> Find(string providerName, string issuer, CancellationToken cancellationToken);
}
