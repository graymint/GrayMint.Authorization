using System.Net;
using GrayMint.Authorization.OpenIdAuthentications;
using GrayMint.Authorization.Test.OpenIdAuthenticationTest.Helper;

namespace GrayMint.Authorization.Test.OpenIdAuthenticationTest.Tests;

// A service that takes its own tokens beside a provider's (OtherTokensScheme): each token is checked by the scheme
// of its own issuer alone, and a token that names a provider never reaches the service's own scheme.
[TestClass]
public class OtherTokensTest : TestBase
{
    private const string Email = "someone@example.com";
    private const string Subject = "account-1";

    [TestMethod]
    public async Task EachTokenGoesToItsOwnIssuersScheme()
    {
        using var provider = new TestProvider();
        await using var testHost = await CreateTestHost(new TestHostOptions {
            Providers = [provider], OtherScheme = OtherSchemeUse.ForOtherTokens
        });

        var user = await testHost.CreateUser(Email);
        await testHost.SignIn(provider.CreateIdToken(Subject, Email));

        // the provider's token, of a tied account, is its user's; the service's own scheme never sees it
        var calls = testHost.OtherSchemeCalls;
        using (var response = await testHost.GetMe(provider.CreateAccessToken(Subject))) {
            Assert.AreEqual(HttpStatusCode.OK, response.StatusCode);
            Assert.AreEqual(user.UserId, await response.Content.ReadAsStringAsync(TestCt));
        }

        Assert.AreEqual(calls, testHost.OtherSchemeCalls);

        // the service's own token goes to its own scheme, and is whom it names there
        using (var response = await testHost.GetMe(TestOtherScheme.CreateToken("own-user"))) {
            Assert.AreEqual(HttpStatusCode.OK, response.StatusCode);
            Assert.AreEqual("own-user", await response.Content.ReadAsStringAsync(TestCt));
        }

        Assert.AreEqual(calls + 1, testHost.OtherSchemeCalls);
    }

    // A token in a provider's name that fails there would pass nowhere else either: the service's own scheme
    // never gets the chance to take it for one of its own.
    [TestMethod]
    [DataRow("audience")]
    [DataRow("type")]
    [DataRow("key")]
    [DataRow("expired")]
    [DataRow("untied")]
    public async Task TokenThatNamesAProviderIsThatProvidersAlone(string what)
    {
        using var provider = new TestProvider();
        using var stranger = new TestProvider("stranger");
        await using var testHost = await CreateTestHost(new TestHostOptions {
            Providers = [provider], OtherScheme = OtherSchemeUse.ForOtherTokens
        });

        await testHost.CreateUser(Email);
        await testHost.SignIn(provider.CreateIdToken(Subject, Email));

        var accessToken = what switch {
            "audience" => provider.CreateToken(new TestToken {
                Subject = Subject, Audience = TestOtherScheme.Audience, Type = OpenIdAuthenticationDefaults.AccessTokenType
            }),
            // an ID token of the provider is signed with the same keys
            "type" => provider.CreateIdToken(Subject, Email),
            "key" => stranger.CreateToken(new TestToken {
                Subject = Subject, Audience = TestProvider.ServiceAudience,
                Type = OpenIdAuthenticationDefaults.AccessTokenType, Issuer = provider.Issuer
            }),
            "expired" => provider.CreateToken(new TestToken {
                Subject = Subject, Audience = TestProvider.ServiceAudience,
                Type = OpenIdAuthenticationDefaults.AccessTokenType, Expires = DateTime.UtcNow.AddMinutes(-2)
            }),
            // a good token of an account that is tied to nobody
            _ => provider.CreateAccessToken("account-2")
        };

        var calls = testHost.OtherSchemeCalls;
        using var response = await testHost.GetMe(accessToken);
        Assert.AreEqual(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.AreEqual(calls, testHost.OtherSchemeCalls);
    }

    [TestMethod]
    public async Task EachOfSeveralProvidersKeepsItsOwnTokens()
    {
        using var first = new TestProvider("first");
        using var second = new TestProvider("second");
        await using var testHost = await CreateTestHost(new TestHostOptions {
            Providers = [first, second], OtherScheme = OtherSchemeUse.ForOtherTokens
        });

        var user = await testHost.CreateUser(Email);
        await testHost.SignIn(second.CreateIdToken(Subject, Email));

        var calls = testHost.OtherSchemeCalls;
        using var response = await testHost.GetMe(second.CreateAccessToken(Subject));
        Assert.AreEqual(HttpStatusCode.OK, response.StatusCode);
        Assert.AreEqual(user.UserId, await response.Content.ReadAsStringAsync(TestCt));
        Assert.AreEqual(calls, testHost.OtherSchemeCalls);
    }

    [TestMethod]
    public async Task NoTokenAtAllIsRefused()
    {
        using var provider = new TestProvider();
        await using var testHost = await CreateTestHost(new TestHostOptions {
            Providers = [provider], OtherScheme = OtherSchemeUse.ForOtherTokens
        });

        using var response = await testHost.Client.GetAsync("/me", TestCt);
        Assert.AreEqual(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    // As before the option: the first provider takes a token of no provider, and refuses it.
    [TestMethod]
    public async Task WithoutTheOptionATokenOfNoProviderIsRefused()
    {
        using var provider = new TestProvider();
        await using var testHost = await CreateTestHost(new TestHostOptions {
            Providers = [provider], OtherScheme = OtherSchemeUse.Registered
        });

        using var response = await testHost.GetMe(TestOtherScheme.CreateToken("own-user"));
        Assert.AreEqual(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.AreEqual(0, testHost.OtherSchemeCalls);
    }
}
