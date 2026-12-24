namespace GrayMint.Authorization.OpenIdAuthentications;

// A tenant of a provider that signs people in for many, as an identity service does: with an issuer and accounts of its own, and
// the provider's keys, audience and applications (OpenIdProviderOptions.HasTenants); or an application of the provider's, with
// the provider's issuer and accounts, and tokens of its own (OpenIdProviderOptions.HasTenantPerApplication).
public sealed class OpenIdTenant
{
    // What a user's binding names it by, as it does a provider: it never changes, also where the tenant's issuer does, and is never
    // given to another tenant or provider.
    public required string Name { get; init; }

    // Written before the address of each of its users, so the same address at the provider or at another of its tenants is another
    // user. It ends in what no address has, such as a space: nobody's address can pass for one of the tenant's users then.
    public required string UserEmailPrefix { get; init; }
}
