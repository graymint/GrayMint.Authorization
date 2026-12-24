namespace GrayMint.Authorization.OpenIdAuthentications;

// Finds the tenant that an application of a provider is, for the providers whose applications are tenants
// (OpenIdProviderOptions.HasTenantPerApplication). They come and go while the service runs. The service registers one, as a
// singleton. It is asked at each request, and answers from what it keeps; a service whose tenants have a host each may answer for
// the request's own alone, and a token of any other is refused then before anything is done.
public interface IOpenIdApplicationTenantResolver
{
    // null for a client id that is no tenant's of the provider
    Task<OpenIdTenant?> Find(string providerName, string clientId, CancellationToken cancellationToken);
}
