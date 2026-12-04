using System.Globalization;
using System.Net;
using System.Security.Claims;
using GrayMint.Authorization.OpenIdAuthentications;
using GrayMint.Authorization.Test.OpenIdAuthenticationTest.Helper;
using GrayMint.Common.ApiClients;

namespace GrayMint.Authorization.Test.OpenIdAuthenticationTest.Tests;

// An action that needs its person's proof at the provider to be of a level, or recent (RFC 9470): the access token's
// acr and auth_time meet it, or the caller is answered with the challenge that says what to ask the provider for.
[TestClass]
public class StepUpTest : TestBase
{
    private const string Email = "someone@example.com";
    private const string Subject = "account-1";

    // A level meets itself and those below it: a phishing-resistant proof meets two factors, not the other way. A level
    // of another name is met by itself alone.
    [TestMethod]
    [DataRow("mfa", "mfa", true)]
    [DataRow("phr", "mfa", true)]
    [DataRow("phr", "phr", true)]
    [DataRow("mfa", "phr", false)]
    [DataRow(null, "mfa", false)]
    [DataRow("urn:example:gold", "urn:example:gold", true)]
    [DataRow("phr", "urn:example:gold", false)]
    [DataRow("urn:example:gold", "mfa", false)]
    public async Task LevelIsMetByItsOwnAndStronger(string? acr, string required, bool isMet)
    {
        using var provider = new TestProvider();
        await using var testHost = await CreateTestHost(provider);
        await TieAccount(testHost, provider);

        using var response = await testHost.GetFresh(CreateAccessToken(provider, acr, DateTimeOffset.UtcNow), required,
            maxAge: null);

        Assert.AreEqual(isMet ? HttpStatusCode.OK : HttpStatusCode.Unauthorized, response.StatusCode);
    }

    // A proof older than max_age is refused; the clocks of the provider and the service may be a minute apart, so a
    // proof the provider took as recent enough isn't refused here again. A token without its time meets no max_age, nor
    // one whose proof is later than now by more than the clocks may be apart.
    [TestMethod]
    [DataRow(240, true)]
    [DataRow(350, true)]
    [DataRow(420, false)]
    [DataRow(-30, true)]
    [DataRow(-3600, false)]
    [DataRow(null, false)]
    public async Task RecentProofMeetsMaxAge(int? secondsAgo, bool isMet)
    {
        using var provider = new TestProvider();
        await using var testHost = await CreateTestHost(provider);
        await TieAccount(testHost, provider);

        var authenticationTime = secondsAgo == null ? (DateTimeOffset?)null : DateTimeOffset.UtcNow.AddSeconds(-secondsAgo.Value);
        using var response = await testHost.GetFresh(CreateAccessToken(provider, "mfa", authenticationTime), "mfa",
            maxAge: 300);

        Assert.AreEqual(isMet ? HttpStatusCode.OK : HttpStatusCode.Unauthorized, response.StatusCode);
    }

    // The refusal is RFC 9470's challenge, which says what to ask the provider for, and GrayMint's error says it too
    // for a browser application, which may not read the header of another origin's answer.
    [TestMethod]
    public async Task RefusalSaysWhatToAskTheProviderFor()
    {
        using var provider = new TestProvider();
        await using var testHost = await CreateTestHost(provider);
        await TieAccount(testHost, provider);

        using var response = await testHost.GetFresh(
            CreateAccessToken(provider, "mfa", DateTimeOffset.UtcNow.AddHours(-1)), "phr", maxAge: 300);

        Assert.AreEqual(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.AreEqual(
            "Bearer error=\"insufficient_user_authentication\", " +
            "error_description=\"The request needs a more recent or a stronger proof of the person.\", " +
            "acr_values=\"phr\", max_age=\"300\"",
            string.Join(", ", response.Headers.WwwAuthenticate.Select(x => x.ToString())));

        var apiError = ApiError.Parse(await response.Content.ReadAsStringAsync(TestCt));
        Assert.IsTrue(apiError.Is<InsufficientUserAuthenticationException>());
        Assert.AreEqual("phr", apiError.Data[InsufficientUserAuthenticationException.AcrValuesKey]);
        Assert.AreEqual("300", apiError.Data[InsufficientUserAuthenticationException.MaxAgeKey]);
    }

    // A requirement of no level and no time is met by any user's token; the challenge names only what was asked.
    [TestMethod]
    public async Task ChallengeNamesOnlyWhatWasAsked()
    {
        using var provider = new TestProvider();
        await using var testHost = await CreateTestHost(provider);
        await TieAccount(testHost, provider);

        using var plain = await testHost.GetFresh(provider.CreateAccessToken(Subject), acr: null, maxAge: null);
        Assert.AreEqual(HttpStatusCode.OK, plain.StatusCode);

        using var timeOnly = await testHost.GetFresh(provider.CreateAccessToken(Subject), acr: null, maxAge: 60);
        Assert.AreEqual(HttpStatusCode.Unauthorized, timeOnly.StatusCode);
        var challenge = string.Join(", ", timeOnly.Headers.WwwAuthenticate.Select(x => x.ToString()));
        Assert.Contains("max_age=\"60\"", challenge);
        Assert.DoesNotContain("acr_values", challenge);
    }

    // The challenge's answer is its own: what the action had said of the body it meant to send, or of keeping it, goes,
    // and no cache keeps the challenge.
    [TestMethod]
    public async Task ChallengeKeepsNoHeaderOfTheActionsOwnBody()
    {
        using var provider = new TestProvider();
        await using var testHost = await CreateTestHost(provider);
        await TieAccount(testHost, provider);

        using var response = await testHost.GetFresh(provider.CreateAccessToken(Subject), "mfa", maxAge: null,
            etag: "\"v1\"");

        Assert.AreEqual(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.IsNull(response.Headers.ETag);
        Assert.IsTrue(response.Headers.CacheControl?.NoStore == true, response.Headers.CacheControl?.ToString());
        Assert.IsFalse(response.Headers.CacheControl?.Public == true);
        Assert.IsTrue(ApiError.Parse(await response.Content.ReadAsStringAsync(TestCt))
            .Is<InsufficientUserAuthenticationException>());
    }

    // Both claims from the principal's own identity, the one the endpoint acts for: never one identity's level with
    // another's time, nor another identity's proof. Where the service names its provider, another provider's level
    // counts for nothing, and a requirement of the provider alone takes its token.
    [TestMethod]
    public void LevelAndTimeComeFromTheOwnTokenOfTheProviderNamed()
    {
        var now = DateTimeOffset.UtcNow;
        var requirement = new AuthenticationRequirement { Acr = "mfa", MaxAge = TimeSpan.FromMinutes(5) };
        var oldPasskey = CreateIdentity("https://id.example/", "phr", now.AddDays(-1));
        var recentNothing = CreateIdentity("https://id.example/", null, now);
        var recentMfa = CreateIdentity("https://id.example/", "mfa", now);
        Assert.IsFalse(requirement.IsMetBy(new ClaimsPrincipal([oldPasskey, recentNothing]), now));
        Assert.IsFalse(requirement.IsMetBy(new ClaimsPrincipal([recentNothing, recentMfa]), now));
        Assert.IsTrue(requirement.IsMetBy(new ClaimsPrincipal([recentMfa, oldPasskey]), now));

        var ofProvider = new AuthenticationRequirement { Acr = "mfa", Issuer = "https://id.example/" };
        Assert.IsTrue(ofProvider.IsMetBy(new ClaimsPrincipal(recentMfa), now));
        Assert.IsFalse(ofProvider.IsMetBy(new ClaimsPrincipal(CreateIdentity("https://other.example/", "mfa", now)), now));

        var providerAlone = new AuthenticationRequirement { Issuer = "https://id.example/" };
        Assert.IsTrue(providerAlone.IsMetBy(new ClaimsPrincipal(recentNothing), now));
        Assert.IsFalse(providerAlone.IsMetBy(new ClaimsPrincipal(new ClaimsIdentity()), now));
    }

    // A requirement that no token could meet, or that the challenge couldn't say, is refused as the service's error.
    [TestMethod]
    [DataRow("mfa phr", 60)]
    [DataRow("", 60)]
    [DataRow("mfa\u0001", 60)]
    [DataRow("mfa", -1)]
    public void RequirementNoTokenCouldMeetIsRefused(string acr, int maxAgeSeconds)
    {
        var requirement = new AuthenticationRequirement { Acr = acr, MaxAge = TimeSpan.FromSeconds(maxAgeSeconds) };
        Assert.ThrowsExactly<InvalidOperationException>(() =>
            requirement.IsMetBy(new ClaimsPrincipal(CreateIdentity("https://id.example/", "mfa", DateTimeOffset.UtcNow)),
                DateTimeOffset.UtcNow));

        // nor can a service throw the refusal itself with what its challenge couldn't say
        Assert.ThrowsExactly<InvalidOperationException>(() =>
            new InsufficientUserAuthenticationException(acr, TimeSpan.FromSeconds(maxAgeSeconds)));
    }

    private static ClaimsIdentity CreateIdentity(string issuer, string? acr, DateTimeOffset authenticationTime)
    {
        var claims = new List<Claim> {
            new("iss", issuer),
            new("auth_time", authenticationTime.ToUnixTimeSeconds().ToString(CultureInfo.InvariantCulture))
        };

        if (acr != null)
            claims.Add(new Claim("acr", acr));

        return new ClaimsIdentity(claims, authenticationType: "Bearer");
    }

    private static async Task TieAccount(TestHost testHost, TestProvider provider)
    {
        await testHost.CreateUser(Email);
        await testHost.SignIn(provider.CreateIdToken(Subject, Email));
    }

    private static string CreateAccessToken(TestProvider provider, string? acr, DateTimeOffset? authenticationTime)
    {
        var claims = new Dictionary<string, object>();
        if (acr != null)
            claims["acr"] = acr;

        if (authenticationTime != null)
            claims["auth_time"] = authenticationTime.Value.ToUnixTimeSeconds();

        return provider.CreateToken(new TestToken {
            Subject = Subject,
            Audience = TestProvider.ServiceAudience,
            Type = OpenIdAuthenticationDefaults.AccessTokenType,
            Claims = claims
        });
    }
}
