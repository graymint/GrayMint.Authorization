using System.Net;
using GrayMint.Authorization.OpenIdAuthentications;
using GrayMint.Authorization.Test.OpenIdAuthenticationTest.Helper;
using Microsoft.IdentityModel.JsonWebTokens;

namespace GrayMint.Authorization.Test.OpenIdAuthenticationTest.Tests;

// A provider whose every application is a tenant of the service: a platform's customers' sites, whose people have one account for all
// of them. The issuer, the keys and the account are the same everywhere, so what a token is for is the whole wall.
[TestClass]
public class ApplicationTenantTest : TestBase
{
    private const string Email = "someone@example.com";
    private const string Subject = "account-1";
    private const string Falcon = "shop-falcon";
    private const string Swift = "shop-swift";

    // one account is a user of its own at each site, and its tokens are each that one's
    [TestMethod]
    public async Task OneAccountIsAUserOfItsOwnAtEachSite()
    {
        using var provider = CreateProvider();
        await using var testHost = await CreateTestHost(provider, CreateTenants());
        var falconUser = await testHost.SignUp(CreateIdToken(provider, Falcon));
        Assert.AreEqual(nameof(OpenIdSignInStatus.Succeeded), falconUser.Status);
        Assert.AreEqual(nameof(OpenIdSignInStatus.NotRegistered), (await testHost.SignIn(CreateIdToken(provider, Swift))).Status);

        // known at one site, its token for another is nobody's there
        await AssertRefused(testHost, CreateAccessToken(provider, GetAudience(Swift)));
        var swiftUser = await testHost.SignUp(CreateIdToken(provider, Swift));
        Assert.AreEqual(nameof(OpenIdSignInStatus.Succeeded), swiftUser.Status);
        Assert.AreNotEqual(falconUser.UserId, swiftUser.UserId);
        await AssertUser(testHost, CreateAccessToken(provider, GetAudience(Falcon)), falconUser.UserId);
        await AssertUser(testHost, CreateAccessToken(provider, GetAudience(Swift)), swiftUser.UserId);
        Assert.AreEqual(falconUser.UserId, (await testHost.GetUserByEmail($"{Falcon} {Email}")).UserId);
    }

    // An access token is for one site alone, by the service's name and the site's: anything else is refused, also where the account is
    // known at every site.
    [TestMethod]
    [DataRow("files.service")]
    [DataRow("files.service/")]
    [DataRow("files.service/shop-heron")]
    [DataRow("files.service/shop-falcon/")]
    [DataRow("files.service/SHOP-FALCON")]
    [DataRow("files.service//shop-falcon")]
    [DataRow("other.service/shop-falcon")]
    [DataRow("shop-falcon")]
    [DataRow("files.service/shop-falcon", "files.service/shop-swift")]
    [DataRow("files.service/shop-falcon", "other.service")]
    public async Task AccessTokenForAnythingElseIsRefused(string audience, string? otherAudience = null)
    {
        using var provider = CreateProvider();
        await using var testHost = await CreateTestHost(provider, CreateTenants());
        foreach (var clientId in new[] { Falcon, Swift })
            await testHost.SignUp(CreateIdToken(provider, clientId));

        await AssertRefused(testHost, CreateAccessToken(provider, audience, otherAudience));
        await AssertUser(testHost, CreateAccessToken(provider, GetAudience(Falcon)),
            (await testHost.GetUserByEmail($"{Falcon} {Email}")).UserId);
    }

    // An ID token is for the site that asked for it, and says so in each of the ways that it can.
    [TestMethod]
    [DataRow("shop-heron", null, null)]
    [DataRow("files.service/shop-falcon", null, null)]
    [DataRow(Falcon, Swift, null)]
    [DataRow(Falcon, Swift, Falcon)]
    [DataRow(Falcon, null, Swift)]
    public async Task IdTokenForAnythingElseIsRefused(string audience, string? otherAudience, string? authorizedParty)
    {
        using var provider = CreateProvider();
        await using var testHost = await CreateTestHost(provider, CreateTenants());
        var idToken = provider.CreateToken(new TestToken {
            Subject = Subject, Audience = audience, Type = "JWT", Email = Email, IsEmailVerified = true,
            OtherAudiences = otherAudience == null ? [] : [otherAudience],
            Claims = authorizedParty == null
                ? new Dictionary<string, object>()
                : new Dictionary<string, object> { [JwtRegisteredClaimNames.Azp] = authorizedParty }
        });

        Assert.AreEqual(nameof(OpenIdSignInStatus.InvalidToken), (await testHost.SignUp(idToken)).Status);
    }

    // a site that is gone takes no token any more, and neither does one whose token somebody else signed
    [TestMethod]
    public async Task SiteThatIsGoneTakesNoToken()
    {
        using var provider = CreateProvider();
        using var stranger = new TestProvider("stranger");
        var tenants = CreateTenants();
        await using var testHost = await CreateTestHost(provider, tenants);
        await testHost.SignUp(CreateIdToken(provider, Falcon));
        await AssertRefused(testHost, stranger.CreateToken(new TestToken {
            Subject = Subject, Audience = GetAudience(Falcon), Type = OpenIdAuthenticationDefaults.AccessTokenType,
            Issuer = provider.Issuer
        }));

        tenants.Remove(Falcon);
        await AssertRefused(testHost, CreateAccessToken(provider, GetAudience(Falcon)));
        Assert.AreEqual(nameof(OpenIdSignInStatus.InvalidToken), (await testHost.SignIn(CreateIdToken(provider, Falcon))).Status);
    }

    // A site is one at the provider's own issuer: the same key and the same site's name under another issuer are no sign-in there, as at a
    // provider that signs for several.
    [TestMethod]
    public async Task SiteOfAnotherIssuerIsNobody()
    {
        using var provider = CreateProvider();
        await using var testHost = await CreateTestHost(provider, CreateTenants());
        await testHost.SignUp(CreateIdToken(provider, Falcon));
        foreach (var issuer in new[] { "https://other.example/", $"{provider.Issuer}/", provider.Issuer.ToUpperInvariant() }) {
            await AssertRefused(testHost, provider.CreateToken(new TestToken {
                Subject = Subject, Audience = GetAudience(Falcon), Type = OpenIdAuthenticationDefaults.AccessTokenType, Issuer = issuer
            }));

            Assert.AreEqual(nameof(OpenIdSignInStatus.InvalidToken), (await testHost.SignIn(provider.CreateToken(new TestToken {
                Subject = Subject, Audience = Falcon, Type = "JWT", Email = Email, IsEmailVerified = true, Issuer = issuer
            }))).Status);
        }
    }

    // A service that knows which site a request is for answers for that one alone: another site's token is refused there, though the
    // account is a user at both.
    [TestMethod]
    public async Task ServiceMayTakeTheRequestsSiteAlone()
    {
        using var provider = CreateProvider();
        var tenants = CreateTenants();
        await using var testHost = await CreateTestHost(provider, tenants);
        foreach (var clientId in new[] { Falcon, Swift })
            await testHost.SignUp(CreateIdToken(provider, clientId));

        tenants.OnlyClientId = Falcon;
        await AssertRefused(testHost, CreateAccessToken(provider, GetAudience(Swift)));
        Assert.AreEqual(nameof(OpenIdSignInStatus.InvalidToken), (await testHost.SignIn(CreateIdToken(provider, Swift))).Status);
        await AssertUser(testHost, CreateAccessToken(provider, GetAudience(Falcon)),
            (await testHost.GetUserByEmail($"{Falcon} {Email}")).UserId);
    }

    // Beside a provider with people of its own: each token is checked by its issuer's rule, and passes by no other's.
    [TestMethod]
    public async Task ProvidersOfBothKindsStandBesideEachOther()
    {
        using var plain = new TestProvider("plain");
        using var provider = CreateProvider();
        await using var testHost = await CreateTestHost(new TestHostOptions {
            Providers = [plain, provider], ApplicationTenants = CreateTenants()
        });

        var user = await testHost.SignUp(plain.CreateIdToken(Subject, Email));
        var falconUser = await testHost.SignUp(CreateIdToken(provider, Falcon));
        await AssertUser(testHost, plain.CreateAccessToken(Subject), user.UserId);
        await AssertUser(testHost, CreateAccessToken(provider, GetAudience(Falcon)), falconUser.UserId);
        await AssertRefused(testHost, CreateAccessToken(plain, GetAudience(Falcon)));
        await AssertRefused(testHost, CreateAccessToken(provider, TestProvider.ServiceAudience));
        Assert.AreEqual(nameof(OpenIdSignInStatus.InvalidToken), (await testHost.SignIn(CreateIdToken(plain, Falcon))).Status);
        Assert.AreEqual(nameof(OpenIdSignInStatus.InvalidToken),
            (await testHost.SignIn(CreateIdToken(provider, TestProvider.ClientId))).Status);
    }

    private static TestProvider CreateProvider()
    {
        return new TestProvider("sites") { HasTenantPerApplication = true };
    }

    private static TestApplicationTenantResolver CreateTenants()
    {
        var tenants = new TestApplicationTenantResolver();
        tenants.Add(Falcon);
        tenants.Add(Swift);
        return tenants;
    }

    private Task<TestHost> CreateTestHost(TestProvider provider, TestApplicationTenantResolver tenants)
    {
        return CreateTestHost(new TestHostOptions { Providers = [provider], ApplicationTenants = tenants });
    }

    private static string GetAudience(string clientId)
    {
        return $"{TestProvider.ServiceAudience}/{clientId}";
    }

    private static string CreateAccessToken(TestProvider provider, string audience, string? otherAudience = null)
    {
        return provider.CreateToken(new TestToken {
            Subject = Subject, Audience = audience, Type = OpenIdAuthenticationDefaults.AccessTokenType,
            OtherAudiences = otherAudience == null ? [] : [otherAudience]
        });
    }

    private static string CreateIdToken(TestProvider provider, string clientId)
    {
        return provider.CreateToken(new TestToken {
            Subject = Subject, Audience = clientId, Type = "JWT", Email = Email, IsEmailVerified = true
        });
    }

    private static async Task AssertUser(TestHost testHost, string accessToken, string? userId)
    {
        using var response = await testHost.GetMe(accessToken);
        Assert.AreEqual(HttpStatusCode.OK, response.StatusCode);
        Assert.AreEqual(userId, await response.Content.ReadAsStringAsync(testHost.CancellationToken));
    }

    private static async Task AssertRefused(TestHost testHost, string accessToken)
    {
        using var response = await testHost.GetMe(accessToken);
        Assert.AreEqual(HttpStatusCode.Unauthorized, response.StatusCode);
    }
}
