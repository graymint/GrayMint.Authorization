namespace GrayMint.Authorization.Test.OpenIdAuthenticationTest.Helper;

public sealed class TestHostOptions
{
    // the providers whose tokens the service takes; the first is the one most tests use
    public required IReadOnlyList<TestProvider> Providers { get; init; }
    public bool AllowSelfRegister { get; init; }

    // the tenants of the first provider; none where not set
    public TestTenantResolver? Tenants { get; init; }

    // the tenants that applications of the providers are; none where not set
    public TestApplicationTenantResolver? ApplicationTenants { get; init; }

    // the service's own tokens beside the providers' (TestOtherScheme)
    public OtherSchemeUse OtherScheme { get; init; }
}

public enum OtherSchemeUse
{
    // the providers' tokens alone
    None,

    // the scheme is there, and the OpenID authentication hands it nothing
    Registered,

    // the scheme takes the tokens of no provider (OtherTokensScheme)
    ForOtherTokens
}
