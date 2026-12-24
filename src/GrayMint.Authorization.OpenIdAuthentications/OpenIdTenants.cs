using Microsoft.Extensions.DependencyInjection;

namespace GrayMint.Authorization.OpenIdAuthentications;

internal static class OpenIdTenants
{
    // The tenant that a token is of: by its issuer, or by the application that it is for (null for one that is for none). Null for a
    // token of the provider's own, and for one that is nobody's (IsRefused).
    public static async Task<OpenIdTenant?> Find(IServiceProvider serviceProvider, OpenIdProviderOptions provider, string issuer,
        string? clientId, CancellationToken cancellationToken)
    {
        // an application is the provider's own: one of the same name at another issuer is another's
        if (provider.HasTenantPerApplication)
            return clientId == null || issuer != provider.Issuer
                ? null
                : await serviceProvider.GetRequiredService<IOpenIdApplicationTenantResolver>()
                    .Find(provider.Name, clientId, cancellationToken);

        return provider.HasTenants && issuer != provider.Issuer
            ? await serviceProvider.GetRequiredService<IOpenIdTenantResolver>().Find(provider.Name, issuer, cancellationToken)
            : null;
    }

    // whether a token for which no tenant was found is no one's
    public static bool IsRefused(OpenIdProviderOptions provider, string issuer, OpenIdTenant? tenant)
    {
        return tenant == null && (provider.HasTenantPerApplication || issuer != provider.Issuer);
    }

    // The application that an access token is for alone, by the audience that names it after the service's; null for a token for
    // anything else, or for more than one.
    public static string? FindClientId(OpenIdProviderOptions provider, IEnumerable<string> audiences)
    {
        var start = $"{provider.Audience}/";
        return audiences.ToArray() is [{ } audience] && audience.Length > start.Length &&
               audience.StartsWith(start, StringComparison.Ordinal)
            ? audience[start.Length..]
            : null;
    }
}
