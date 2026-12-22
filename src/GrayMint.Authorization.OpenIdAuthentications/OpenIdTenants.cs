using Microsoft.Extensions.DependencyInjection;

namespace GrayMint.Authorization.OpenIdAuthentications;

internal static class OpenIdTenants
{
    // the tenant an issuer is, or null for the provider's own issuer and for one that is nobody's
    public static async Task<OpenIdTenant?> Find(IServiceProvider serviceProvider, OpenIdProviderOptions provider, string issuer,
        CancellationToken cancellationToken)
    {
        return provider.HasTenants && issuer != provider.Issuer
            ? await serviceProvider.GetRequiredService<IOpenIdTenantResolver>().Find(provider.Name, issuer, cancellationToken)
            : null;
    }
}
