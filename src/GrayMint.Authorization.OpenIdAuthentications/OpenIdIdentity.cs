namespace GrayMint.Authorization.OpenIdAuthentications;

// Who a provider's ID token says a person is.
public sealed class OpenIdIdentity
{
    // the provider, or its tenant, by the name that a user's binding has
    public required string ProviderName { get; init; }

    // what stands before the address of a tenant's user; nothing for a user of the provider's own
    public required string UserEmailPrefix { get; init; }

    // the provider's own id of the account, which never changes
    public required string Subject { get; init; }
    public required string? Email { get; init; }
    public required bool IsEmailVerified { get; init; }
    public required string? Name { get; init; }
}
