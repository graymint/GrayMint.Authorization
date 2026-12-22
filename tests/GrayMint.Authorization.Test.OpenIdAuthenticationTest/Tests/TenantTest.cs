using System.Net;
using GrayMint.Authorization.OpenIdAuthentications;
using GrayMint.Authorization.Test.OpenIdAuthenticationTest.Helper;

namespace GrayMint.Authorization.Test.OpenIdAuthenticationTest.Tests;

// A provider that signs people in for tenants too, each under an issuer of its own, by the provider's keys.
[TestClass]
public class TenantTest : TestBase
{
    private const string Email = "someone@example.com";
    private const string Subject = "account-1";

    // The same person at the provider and at two tenants has three accounts, and is three users here: what one may do says nothing of
    // the others.
    [TestMethod]
    public async Task AccountOfATenantIsAUserOfItsOwn()
    {
        using var provider = new TestProvider();
        var tenants = new TestTenantResolver();
        tenants.Add("falcon");
        tenants.Add("swift");
        await using var testHost = await CreateTestHost(provider, tenants);
        var user = await testHost.CreateUser(Email);
        await SignIn(testHost, provider.CreateIdToken(Subject, Email), user.UserId);

        var falconIssuer = TestTenantResolver.GetIssuer("falcon");
        var unknown = await testHost.SignIn(provider.CreateIdToken(Subject, Email, falconIssuer));
        Assert.AreEqual(nameof(OpenIdSignInStatus.NotRegistered), unknown.Status, "the provider's user is not the tenant's");

        var falconUser = await testHost.SignUp(provider.CreateIdToken(Subject, Email, falconIssuer));
        var swiftUser = await testHost.SignUp(provider.CreateIdToken(Subject, Email, TestTenantResolver.GetIssuer("swift")));
        Assert.AreEqual(nameof(OpenIdSignInStatus.Succeeded), falconUser.Status);
        Assert.AreEqual(nameof(OpenIdSignInStatus.Succeeded), swiftUser.Status);
        Assert.HasCount(3, new[] { user.UserId, falconUser.UserId, swiftUser.UserId }.Distinct());
        Assert.AreEqual(falconUser.UserId, (await testHost.GetUserByEmail($"falcon {Email}")).UserId);

        // each token is its own tenant's user's
        await AssertUser(testHost, provider.CreateAccessToken(Subject), user.UserId);
        await AssertUser(testHost, provider.CreateAccessToken(Subject, falconIssuer), falconUser.UserId);
        await AssertUser(testHost, provider.CreateAccessToken(Subject, TestTenantResolver.GetIssuer("swift")), swiftUser.UserId);
    }

    // someone whom the service made a user of a tenant's by their address, before they ever came
    [TestMethod]
    public async Task FirstSignInAtATenantTiesTheTenantsUser()
    {
        using var provider = new TestProvider();
        var tenants = new TestTenantResolver();
        tenants.Add("falcon");
        await using var testHost = await CreateTestHost(provider, tenants);
        await testHost.CreateUser(Email);
        var falconUser = await testHost.CreateUser($"falcon {Email}");

        await SignIn(testHost, provider.CreateIdToken(Subject, Email, TestTenantResolver.GetIssuer("falcon")), falconUser.UserId);
    }

    // The provider's keys sign for whoever is a tenant there: only an issuer that the service knows of is one here.
    [TestMethod]
    [DataRow("unknown issuer")]
    [DataRow("tenant that is gone")]
    [DataRow("no tenants")]
    [DataRow("another provider's key")]
    public async Task IssuerThatIsNoTenantIsRefused(string what)
    {
        using var provider = new TestProvider();
        using var otherProvider = new TestProvider("other");
        var tenants = new TestTenantResolver();
        tenants.Add("falcon");
        await using var testHost = await CreateTestHost(provider, what == "no tenants" ? null : tenants);
        var issuer = TestTenantResolver.GetIssuer("falcon");
        if (what != "no tenants")
            await testHost.SignUp(provider.CreateIdToken(Subject, Email, issuer));

        if (what == "tenant that is gone")
            tenants.Remove(issuer);

        var usedIssuer = what == "unknown issuer" ? $"{issuer}more/" : issuer;
        var signer = what == "another provider's key" ? otherProvider : provider;
        var signIn = await testHost.SignIn(signer.CreateIdToken(Subject, Email, usedIssuer));
        Assert.AreEqual(nameof(OpenIdSignInStatus.InvalidToken), signIn.Status);

        using var response = await testHost.GetMe(signer.CreateAccessToken(Subject, usedIssuer));
        Assert.AreEqual(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    // the accounts are tied under the tenant's name, so they stay as it moves to another host
    [TestMethod]
    public async Task TenantKeepsItsUsersUnderAnotherIssuer()
    {
        using var provider = new TestProvider();
        var tenants = new TestTenantResolver();
        tenants.Add("falcon");
        await using var testHost = await CreateTestHost(provider, tenants);
        var oldIssuer = TestTenantResolver.GetIssuer("falcon");
        var user = await testHost.SignUp(provider.CreateIdToken(Subject, Email, oldIssuer));

        const string newIssuer = "https://id.falcon.test/";
        tenants.Remove(oldIssuer);
        tenants.Add("falcon", newIssuer);
        await AssertUser(testHost, provider.CreateAccessToken(Subject, newIssuer), user.UserId);
        await SignIn(testHost, provider.CreateIdToken(Subject, Email, newIssuer), user.UserId);
    }

    private Task<TestHost> CreateTestHost(TestProvider provider, TestTenantResolver? tenants)
    {
        return CreateTestHost(new TestHostOptions { Providers = [provider], Tenants = tenants });
    }

    private static async Task SignIn(TestHost testHost, string idToken, string? userId)
    {
        var signIn = await testHost.SignIn(idToken);
        Assert.AreEqual(nameof(OpenIdSignInStatus.Succeeded), signIn.Status);
        Assert.AreEqual(userId, signIn.UserId);
    }

    private static async Task AssertUser(TestHost testHost, string accessToken, string? userId)
    {
        using var response = await testHost.GetMe(accessToken);
        Assert.AreEqual(HttpStatusCode.OK, response.StatusCode);
        Assert.AreEqual(userId, await response.Content.ReadAsStringAsync(testHost.CancellationToken));
    }
}
