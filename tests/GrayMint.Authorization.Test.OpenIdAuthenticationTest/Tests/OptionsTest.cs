using GrayMint.Authorization.OpenIdAuthentications;

namespace GrayMint.Authorization.Test.OpenIdAuthenticationTest.Tests;

// A mistake in the settings would only show at the first request, as tokens that are all refused: the
// service doesn't start with one.
[TestClass]
public class OptionsTest
{
    [TestMethod]
    public void GoodOptionsPass()
    {
        Create(CreateProvider("main", "https://id.example.com/")).Validate();
    }

    [TestMethod]
    public void ServiceNeedsAProvider()
    {
        Assert.Throws<InvalidOperationException>(() => new OpenIdAuthenticationOptions().Validate());
    }

    [TestMethod]
    [DataRow("", "https://id.example.com/", "files")]
    [DataRow("main", "id.example.com", "files")]
    [DataRow("main", "http://id.example.com/", "files")]
    [DataRow("main", "https://id.example.com/", "")]
    public void ProviderNeedsANameAnHttpsIssuerAndAnAudience(string name, string issuer, string audience)
    {
        var provider = new OpenIdProviderOptions { Name = name, Issuer = issuer, Audience = audience };
        Assert.Throws<InvalidOperationException>(() => Create(provider).Validate());
    }

    [TestMethod]
    public void PlainHttpIssuerIsForADevelopersMachine()
    {
        var provider = new OpenIdProviderOptions {
            Name = "main", Issuer = "http://localhost:5280/", Audience = "files", AllowInsecureHttp = true
        };

        Create(provider).Validate();
    }

    // Two providers under one name would share their users, and one issuer under two names would have its
    // accounts tied twice.
    [TestMethod]
    public void ProviderAndIssuerAreNamedOnce()
    {
        Assert.Throws<InvalidOperationException>(() => Create(
            CreateProvider("main", "https://id.example.com/"),
            CreateProvider("main", "https://other.example.com/")).Validate());

        Assert.Throws<InvalidOperationException>(() => Create(
            CreateProvider("main", "https://id.example.com/"),
            CreateProvider("other", "https://id.example.com/")).Validate());
    }

    // a token of an unknown issuer goes to the one place that may know it
    [TestMethod]
    public void TenantsAreOneProvidersAndLeaveNoOtherTokens()
    {
        var withTenants = CreateProvider("main", "https://id.example.com/", hasTenants: true);
        Create(withTenants, CreateProvider("other", "https://other.example.com/")).Validate();
        Assert.Throws<InvalidOperationException>(() => Create(
            withTenants, CreateProvider("other", "https://other.example.com/", hasTenants: true)).Validate());

        Assert.Throws<InvalidOperationException>(() => new OpenIdAuthenticationOptions {
            Providers = [withTenants], OtherTokensScheme = "Own"
        }.Validate());
    }

    [TestMethod]
    public void ProviderNeedsAWayItSignsAndNoEmptyApplication()
    {
        var noAlgorithm = new OpenIdProviderOptions {
            Name = "main", Issuer = "https://id.example.com/", Audience = "files", Algorithms = []
        };

        Assert.Throws<InvalidOperationException>(() => Create(noAlgorithm).Validate());

        var emptyClient = new OpenIdProviderOptions {
            Name = "main", Issuer = "https://id.example.com/", Audience = "files", ClientIds = ["app", ""]
        };

        Assert.Throws<InvalidOperationException>(() => Create(emptyClient).Validate());
    }

    [TestMethod]
    public void CacheTimeoutIsMoreThanNothing()
    {
        var options = new OpenIdAuthenticationOptions {
            Providers = [CreateProvider("main", "https://id.example.com/")],
            CacheTimeout = TimeSpan.Zero
        };

        Assert.Throws<InvalidOperationException>(options.Validate);
    }

    // Applications that are tenants are each found by the service as it runs, so none is named here; and one provider's tenants are
    // told apart in one way. Several providers may have such applications, as a token names its issuer.
    [TestMethod]
    public void ProviderWithATenantPerApplicationNamesNone()
    {
        Create(CreatePerApplication("main"), CreatePerApplication("other")).Validate();
        Create(CreatePerApplication("main"), CreateProvider("other", "https://other.example.com/", hasTenants: true)).Validate();
        var named = Assert.Throws<InvalidOperationException>(Create(CreatePerApplication("main", clientIds: ["app"])).Validate);
        Assert.Contains("names ClientIds", named.Message);
        var both = Assert.Throws<InvalidOperationException>(Create(CreatePerApplication("main", hasTenants: true)).Validate);
        Assert.Contains("not both", both.Message);
        return;

        static OpenIdProviderOptions CreatePerApplication(string name, bool hasTenants = false, IReadOnlyList<string>? clientIds = null)
        {
            return new OpenIdProviderOptions {
                Name = name, Issuer = $"https://{name}.example.com/", Audience = "files", ClientIds = clientIds ?? [],
                HasTenants = hasTenants, HasTenantPerApplication = true
            };
        }
    }

    // The scheme for the tokens of no provider is of another kind: one of this authentication's own would hand the
    // request back to it, round and round.
    [TestMethod]
    [DataRow("")]
    [DataRow(" ")]
    [DataRow(OpenIdAuthenticationDefaults.AuthenticationScheme)]
    [DataRow(OpenIdAuthenticationDefaults.AuthenticationScheme + ":main")]
    public void SchemeForOtherTokensIsOfAnotherKind(string scheme)
    {
        var options = new OpenIdAuthenticationOptions {
            Providers = [CreateProvider("main", "https://id.example.com/")],
            OtherTokensScheme = scheme
        };

        Assert.Throws<InvalidOperationException>(options.Validate);

        new OpenIdAuthenticationOptions {
            Providers = [CreateProvider("main", "https://id.example.com/")],
            OtherTokensScheme = "GrayMint"
        }.Validate();
    }

    private static OpenIdProviderOptions CreateProvider(string name, string issuer, bool hasTenants = false)
    {
        return new OpenIdProviderOptions {
            Name = name, Issuer = issuer, Audience = "files", ClientIds = ["app"], HasTenants = hasTenants
        };
    }

    private static OpenIdAuthenticationOptions Create(params IReadOnlyList<OpenIdProviderOptions> providers)
    {
        return new OpenIdAuthenticationOptions { Providers = providers };
    }
}
