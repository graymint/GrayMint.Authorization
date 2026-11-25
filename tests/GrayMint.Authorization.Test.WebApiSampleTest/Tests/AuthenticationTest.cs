using System.IdentityModel.Tokens.Jwt;
using System.Net;
using System.Net.Http.Headers;
using System.Security.Authentication;
using System.Security.Claims;
using GrayMint.Authorization.Abstractions;
using GrayMint.Authorization.Authentications;
using GrayMint.Authorization.Authentications.Utils;
using GrayMint.Authorization.PermissionAuthorizations;
using GrayMint.Authorization.RoleManagement.RoleProviders;
using GrayMint.Authorization.Test.WebApiSample.Client;
using GrayMint.Authorization.Test.WebApiSample.Security;
using GrayMint.Authorization.Test.WebApiSampleTest.Helper;
using GrayMint.Authorization.UserManagement.Abstractions;
using GrayMint.Authorization.UserManagement.UserProviders;
using GrayMint.Common.ApiClients;
using GrayMint.Common.Utils;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using ApiKeyOptions = GrayMint.Authorization.Authentications.Dtos.ApiKeyOptions;
using TokenUse = GrayMint.Authorization.Authentications.Dtos.TokenUse;
using TokenRefreshType = GrayMint.Authorization.Authentications.Dtos.RefreshTokenType;

namespace GrayMint.Authorization.Test.WebApiSampleTest.Tests;

[TestClass]
public class AuthenticationTest : TestBase
{
    [TestMethod]
    public async Task Foo()
    {
        await Task.Delay(1000);
        await Task.Delay(1000);
    }

    [TestMethod]
    public async Task LockUser()
    {
        using var testInit = await CreateTestInit();
        var apiKey = await testInit.AddNewBot(Roles.AppWriter);

        // make sure the current token is working
        await testInit.ItemsClient.CreateByPermissionAsync(testInit.AppId);

        var userProvider = testInit.Scope.ServiceProvider.GetRequiredService<IUserProvider>();
        await userProvider.Update(apiKey.UserId, new UserUpdateRequest { IsDisabled = true }, TestCt);

        await TestUtil.AssertApiException(HttpStatusCode.Unauthorized,
            testInit.ItemsClient.CreateByPermissionAsync(testInit.AppId),
            "make sure the current token is not working anymore");
    }

    [TestMethod]
    public async Task ResetAuthUserToken()
    {
        using var testInit = await CreateTestInit();
        await testInit.AddNewBot(Roles.SystemAdmin);
        var apiKey = await testInit.AuthenticationClient.ResetCurrentUserApiKeyAsync();

        // call api buy retrieved token
        testInit.SetApiKey(apiKey);
        await testInit.AppsClient.CreateAppAsync(new AppCreateRequest { AppName = Guid.NewGuid().ToString() });

        //reset token
        await testInit.AuthenticationClient.ResetCurrentUserApiKeyAsync();
        await TestUtil.AssertApiException(HttpStatusCode.Unauthorized,
            testInit.AppsClient.CreateAppAsync(new AppCreateRequest { AppName = Guid.NewGuid().ToString() }));
    }

    [TestMethod]
    public async Task ResetSystemBotAuthToken()
    {
        using var testInit = await CreateTestInit();
        var user = await testInit.AddNewBot(Roles.SystemAdmin);

        // call api buy retrieved token
        var apiKey = await testInit.TeamClient.ResetBotApiKeyAsync(user.UserId);
        testInit.SetApiKey(apiKey);
        await testInit.AppsClient.CreateAppAsync(new AppCreateRequest { AppName = Guid.NewGuid().ToString() });

        //reset token
        await testInit.TeamClient.ResetBotApiKeyAsync(user.UserId);
        await TestUtil.AssertApiException(HttpStatusCode.Unauthorized,
            testInit.AppsClient.CreateAppAsync(new AppCreateRequest { AppName = Guid.NewGuid().ToString() }));
    }

    [TestMethod]
    public async Task ResetAppBotAuthToken()
    {
        using var testInit = await CreateTestInit();
        var apiKey = await testInit.AddNewBot(Roles.AppAdmin, false);
        var userRoles =
            await testInit.TeamClient.ListUserRolesAsync(resourceId: testInit.AppResourceId, userId: apiKey.UserId);

        var userRole = userRoles.Items.Single();
        Assert.IsNotNull(userRole.User);
        Assert.IsNull(userRole.User.AccessedTime, "Newly created bot should not have AccessTime before login.");

        // call api buy retrieved token
        apiKey = await testInit.TeamClient.ResetBotApiKeyAsync(apiKey.UserId);
        testInit.SetApiKey(apiKey);
        await testInit.ItemsClient.CreateByPermissionAsync(testInit.AppId);

        //reset token
        await testInit.TeamClient.ResetBotApiKeyAsync(apiKey.UserId);
        await TestUtil.AssertApiException(HttpStatusCode.Unauthorized,
            testInit.ItemsClient.CreateByPermissionAsync(testInit.AppId));
    }

    [TestMethod]
    public async Task ResetBotAuthToken_should_not_work_for_user()
    {
        using var testInit = await CreateTestInit();
        var userRole = await testInit.AddNewUser(Roles.SystemAdmin);
        Assert.IsNotNull(userRole.User);
        await TestUtil.AssertApiException(HttpStatusCode.Forbidden,
            testInit.TeamClient.ResetBotApiKeyAsync(userRole.User.UserId));
    }

    [TestMethod]
    public async Task SignUp()
    {
        using var testInit = await CreateTestInit();
        var userEmail = TestInit.NewEmail();

        // ------------
        // Check: 
        // ------------
        var idToken = await testInit.CreateUnregisteredUserIdToken(userEmail);
        testInit.HttpClient.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", idToken);
        await TestUtil.AssertApiException(HttpStatusCode.Unauthorized,
            testInit.AuthenticationClient.GetCurrentUserAsync(),
            "New user should not exist if not he hasn't registered yet");

        // ------------
        // Check: Register current user
        // ------------
        var apiKey = await testInit.AuthenticationClient.SignUpAsync(new SignUpRequest { IdToken = idToken });
        testInit.SetApiKey(apiKey);

        var user = await testInit.AuthenticationClient.GetCurrentUserAsync();
        Assert.AreEqual(userEmail, user.Email);

        // Get App Get
        var apps = await testInit.TeamClient.ListCurrentUserResourcesAsync();
        Assert.IsEmpty(apps);
    }

    [TestMethod]
    public async Task SignUp_with_unverified_email_creates_no_user()
    {
        using var testInit = await CreateTestInit();
        var userEmail = TestInit.NewEmail();

        // an unverified email can not sign up
        var idToken = await testInit.CreateUnregisteredUserIdToken(userEmail, isEmailVerified: false);
        await TestUtil.AssertApiException(HttpStatusCode.Unauthorized,
            testInit.AuthenticationClient.SignUpAsync(new SignUpRequest { IdToken = idToken }));

        // nor did it leave a user that holds the email: it signs up once verified
        await testInit.SignUpNewUser(userEmail);
        var user = await testInit.AuthenticationClient.GetCurrentUserAsync();
        Assert.AreEqual(userEmail, user.Email);
    }

    [TestMethod]
    public async Task RefreshToken_should_extend_expiration()
    {
        using var testInit = await CreateTestInit();
        var apiKey1 = await testInit.SignUpNewUser(refreshTokenType: RefreshTokenType.Web);
        Assert.IsNotNull(apiKey1.RefreshToken);

        testInit.SetApiKey(apiKey1);
        await Task.Delay(1000);

        var apiKey2 = await testInit.AuthenticationClient.RefreshTokenAsync(
            new RefreshTokenRequest { RefreshToken = apiKey1.RefreshToken.Value });

        Assert.IsNotNull(apiKey2.RefreshToken);
        testInit.SetApiKey(apiKey2);
        await Task.Delay(1000);

        var apiKey3 = await testInit.AuthenticationClient.RefreshTokenAsync(
            new RefreshTokenRequest { RefreshToken = apiKey2.RefreshToken.Value });

        testInit.SetApiKey(apiKey3);

        Assert.IsLessThan(apiKey2.AccessToken.ExpirationTime, apiKey1.AccessToken.ExpirationTime);
        Assert.IsLessThan(apiKey3.AccessToken.ExpirationTime, apiKey2.AccessToken.ExpirationTime);
        Assert.IsTrue(apiKey1.RefreshToken?.ExpirationTime < apiKey2.RefreshToken?.ExpirationTime);
        Assert.IsTrue(apiKey2.RefreshToken?.ExpirationTime < apiKey3.RefreshToken?.ExpirationTime);
    }

    [TestMethod]
    public async Task Fail_refresh_a_token_more_than_long_expiration()
    {
        using var testInit = await CreateTestInit(new Dictionary<string, string?> {
            { "Auth:SessionWebTimeout", "00:00:02" }
        });

        var apiKey = await testInit.SignUpNewUser(refreshTokenType: RefreshTokenType.Web);
        Assert.IsNotNull(apiKey.RefreshToken);

        // should not extend more than long expiration
        var refreshToken = apiKey.RefreshToken.Value;
        var isAnySuccess = false;
        var ex = await Assert.ThrowsAsync<ApiException>(async () => {
            for (var i = 0; i < 5; i++) {
                await Task.Delay(1000);
                var renewed = await testInit.AuthenticationClient.RefreshTokenAsync(
                    new RefreshTokenRequest { RefreshToken = refreshToken });

                Assert.IsNotNull(renewed.RefreshToken);
                testInit.SetApiKey(renewed);
                refreshToken = renewed.RefreshToken.Value;
                isAnySuccess = true;
            }
        }, "Unauthorized Exception was expected.");

        Assert.IsTrue(isAnySuccess);
        Assert.AreEqual((int)HttpStatusCode.Unauthorized, ex.StatusCode);
    }

    [TestMethod]
    public async Task RefreshToken_with_short_expiration()
    {
        using var testInit = await CreateTestInit(new Dictionary<string, string?> {
            { "Auth:RefreshTokenWebTimeout", "00:01:00" },
            { "Auth:RefreshTokenAppTimeout", "00:10:00" }
        });

        var apiKey = await testInit.SignUpNewUser(refreshTokenType: RefreshTokenType.Web);
        Assert.IsNotNull(apiKey.RefreshToken);
        Assert.IsLessThanOrEqualTo(DateTime.UtcNow.AddMinutes(2), apiKey.RefreshToken.ExpirationTime);

        apiKey = await testInit.AuthenticationClient.RefreshTokenAsync(new RefreshTokenRequest
            { RefreshToken = apiKey.RefreshToken.Value });

        Assert.IsNotNull(apiKey.RefreshToken);
        Assert.IsLessThanOrEqualTo(DateTime.UtcNow.AddMinutes(2), apiKey.RefreshToken.ExpirationTime);
    }

    [TestMethod]
    public async Task RefreshToken_with_long_expiration()
    {
        using var testInit = await CreateTestInit(new Dictionary<string, string?> {
            { "Auth:RefreshTokenWebTimeout", "00:01:00" },
            { "Auth:RefreshTokenAppTimeout", "00:10:00" }
        });

        var apiKey = await testInit.SignUpNewUser(refreshTokenType: RefreshTokenType.App);
        Assert.IsNotNull(apiKey.RefreshToken);
        Assert.IsTrue(apiKey.RefreshToken.ExpirationTime > DateTime.UtcNow.AddMinutes(5) &&
                      apiKey.RefreshToken.ExpirationTime < DateTime.UtcNow.AddMinutes(10));

        apiKey = await testInit.AuthenticationClient.RefreshTokenAsync(new RefreshTokenRequest
            { RefreshToken = apiKey.RefreshToken.Value });

        Assert.IsNotNull(apiKey.RefreshToken);
        Assert.IsTrue(apiKey.RefreshToken.ExpirationTime > DateTime.UtcNow.AddMinutes(5) &&
                      apiKey.RefreshToken.ExpirationTime < DateTime.UtcNow.AddMinutes(10));
    }

    [TestMethod]
    public async Task Fail_generate_refresh_token_if_disabled_in_settings()
    {
        using var testInit = await CreateTestInit(new Dictionary<string, string?> {
            { "Auth:AllowRefreshToken", "false" },
            { "Auth:RefreshTokenAppTimeout", "00:10:00" }
        });

        await TestUtil.AssertApiException<UnauthorizedAccessException>(
            testInit.SignUpNewUser(refreshTokenType: RefreshTokenType.App));
    }

    [TestMethod]
    public async Task Fail_sign_in_by_refresh_token()
    {
        using var testInit = await CreateTestInit();
        var apiKey = await testInit.SignUpNewUser();

        testInit.HttpClient.DefaultRequestHeaders.Authorization =
            new AuthenticationHeaderValue("Bearer", apiKey.RefreshToken?.Value);

        await TestUtil.AssertApiException(HttpStatusCode.Unauthorized,
            testInit.AuthenticationClient.GetCurrentUserAsync(),
            "Refresh token should not be used for sign in.");
    }

    [TestMethod]
    public async Task Fail_refresh_by_access_token()
    {
        using var testInit = await CreateTestInit();
        var apiKey = await testInit.SignUpNewUser();
        await TestUtil.AssertApiException(HttpStatusCode.Unauthorized,
            testInit.AuthenticationClient.RefreshTokenAsync(new RefreshTokenRequest
                { RefreshToken = apiKey.AccessToken.Value }),
            "Access token should not be used as refresh_token.");
    }

    [TestMethod]
    public async Task Fail_refresh_by_id_token()
    {
        using var testInit = await CreateTestInit();
        var idToken = await testInit.CreateUnregisteredUserIdToken();
        await TestUtil.AssertApiException(HttpStatusCode.Unauthorized,
            testInit.AuthenticationClient.RefreshTokenAsync(new RefreshTokenRequest { RefreshToken = idToken }),
            "Id token should not be used as refresh_token.");
    }


    [TestMethod]
    public async Task Fail_refresh_a_revoked_token()
    {
        using var testInit = await CreateTestInit();
        var apiKey = await testInit.SignUpNewUser(refreshTokenType: RefreshTokenType.Web);
        Assert.IsNotNull(apiKey.RefreshToken);

        await testInit.AuthenticationClient.RefreshTokenAsync(new RefreshTokenRequest
            { RefreshToken = apiKey.RefreshToken.Value });

        await testInit.AuthenticationClient.RefreshTokenAsync(new RefreshTokenRequest
            { RefreshToken = apiKey.RefreshToken.Value });

        await testInit.AuthenticationClient.ResetCurrentUserApiKeyAsync();
        await TestUtil.AssertApiException(HttpStatusCode.Unauthorized,
            testInit.AuthenticationClient.RefreshTokenAsync(new RefreshTokenRequest
                { RefreshToken = apiKey.RefreshToken.Value }),
            "Revoked token should not be refreshed.");
    }

    [TestMethod]
    public async Task Token_without_auth_code_is_refused()
    {
        using var testInit = await CreateTestInit();
        var bot = await testInit.AddNewBot(Roles.AppReader);
        await testInit.TeamClient.ListCurrentUserResourcesAsync();

        // the same bot's token, signed with the server's own key but carrying no auth code
        var options = testInit.AuthenticationOptions;
        var token = JwtUtil.CreateSymmetricJwt(options.Secret, options.Issuer, options.Audience ?? options.Issuer,
            subject: bot.UserId,
            claims: [
                new Claim(GrayMintClaimTypes.TokenUse, TokenUse.Access),
                new Claim(GrayMintClaimTypes.Version, "2", ClaimValueTypes.Integer)
            ],
            expirationTime: DateTime.UtcNow.AddHours(1));

        testInit.HttpClient.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", token);
        await TestUtil.AssertApiException(HttpStatusCode.Unauthorized,
            testInit.TeamClient.ListCurrentUserResourcesAsync());
    }

    [TestMethod]
    public async Task Extra_audiences_are_accepted_but_never_issued()
    {
        using var testInit = await CreateTestInit(
            appSettings: new Dictionary<string, string?> { ["Auth:Audiences:0"] = "old-audience" });

        var apiKey = await testInit.SignUpNewUser();
        var user = await testInit.UserProvider.Get(apiKey.UserId, TestCt);
        var options = testInit.AuthenticationOptions;

        // our own tokens carry the main audience only
        var issuedToken = new JwtSecurityTokenHandler().ReadJwtToken(apiKey.AccessToken.Value);
        Assert.AreEqual(options.Audience ?? options.Issuer, issuedToken.Audiences.Single());

        // a token for the extra audience works, any other audience doesn't
        foreach (var audience in new[] { "old-audience", "other-audience" }) {
            var token = JwtUtil.CreateSymmetricJwt(options.Secret, options.Issuer, audience,
                subject: apiKey.UserId,
                claims: [
                    new Claim(GrayMintClaimTypes.TokenUse, TokenUse.Access),
                    new Claim(GrayMintClaimTypes.Version, "2", ClaimValueTypes.Integer),
                    new Claim(GrayMintClaimTypes.AuthCode, user.AuthorizationCode ?? string.Empty)
                ],
                expirationTime: DateTime.UtcNow.AddHours(1));

            testInit.HttpClient.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", token);

            if (audience == "old-audience")
                await testInit.TeamClient.ListCurrentUserResourcesAsync();
            else
                await TestUtil.AssertApiException(HttpStatusCode.Unauthorized,
                    testInit.TeamClient.ListCurrentUserResourcesAsync());
        }
    }

    [TestMethod]
    public async Task Sign_in_keeps_only_profile_claims()
    {
        using var testInit = await CreateTestInit();

        // an id token that also carries a permission and a role
        var permissionClaim = PermissionAuthorization.BuildPermissionClaim(testInit.AppResourceId, Permissions.CustomerRead);
        var apiKey = await testInit.SignUpNewUser(claims: [
            permissionClaim,
            new Claim(ClaimTypes.Role, Roles.SystemAdmin.RoleName),
            new Claim(ClaimTypes.GivenName, "Ada")
        ]);

        var accessToken = new JwtSecurityTokenHandler().ReadJwtToken(apiKey.AccessToken.Value);
        Assert.DoesNotContain(x => x.Type == permissionClaim.Type, accessToken.Claims);
        Assert.DoesNotContain(x => x.Type is "role" or ClaimTypes.Role, accessToken.Claims);
        Assert.Contains(x => x.Value == "Ada", accessToken.Claims);
    }

    [TestMethod]
    public async Task Current_user_answer_hides_internal_fields()
    {
        using var testInit = await CreateTestInit();
        var apiKey = await testInit.AddNewBot(Roles.AppReader);
        await testInit.UserProvider.Update(apiKey.UserId, new UserUpdateRequest {
            Description = Guid.NewGuid().ToString(),
            ExData = Guid.NewGuid().ToString()
        }, TestCt);

        var user = await testInit.AuthenticationClient.GetCurrentUserAsync();
        Assert.IsNull(user.AuthorizationCode);
        Assert.IsNull(user.Description);
        Assert.IsNull(user.ExData);
    }

    [TestMethod]
    public async Task Current_user_answer_leaves_the_providers_user_as_it_was()
    {
        var handedOutUsers = new HandedOutUsers();
        using var testInit = await CreateTestInit(handedOutUsers: handedOutUsers);

        // a caller with a value in every field the answer hides, so hiding any of them in place shows
        var apiKey = await testInit.AddNewBot(Roles.AppReader);
        await testInit.UserProvider.Update(apiKey.UserId, new UserUpdateRequest {
            Description = Guid.NewGuid().ToString(),
            ExData = Guid.NewGuid().ToString()
        }, TestCt);

        await testInit.Scope.ServiceProvider.GetRequiredService<UserProvider>().UpdateAccessedTime(apiKey.UserId,
            TestCt);

        await testInit.AuthenticationClient.GetCurrentUserAsync();
        Assert.IsNotEmpty(handedOutUsers.GetAll());
        Assert.IsEmpty(handedOutUsers.GetChanged());
    }

    [TestMethod]
    public async Task Refresh_keeps_an_explicit_session_end()
    {
        using var testInit = await CreateTestInit();
        var user = await testInit.SignUpNewUser(setAsCurrent: false);

        // a session a host ends in a minute
        var sessionEnd = JwtUtil.UtcNow.AddMinutes(1);
        var grayMintAuthentication = testInit.Scope.ServiceProvider.GetRequiredService<GrayMintAuthentication>();
        var claimsIdentity = new ClaimsIdentity([
            new Claim(JwtRegisteredClaimNames.Sub, user.UserId),
            ClaimUtil.CreateClaimTime(JwtRegisteredClaimNames.AuthTime, JwtUtil.UtcNow)
        ]);

        var apiKey = await grayMintAuthentication.CreateApiKey(claimsIdentity, new ApiKeyOptions {
            RefreshTokenType = TokenRefreshType.Web,
            RefreshTokenMaxExpirationTime = sessionEnd
        });

        Assert.IsNotNull(apiKey.RefreshToken);
        Assert.IsLessThanOrEqualTo(sessionEnd, apiKey.AccessToken.ExpirationTime);
        Assert.IsLessThanOrEqualTo(sessionEnd, apiKey.RefreshToken.ExpirationTime);

        // every renewal ends with it, and carries it on to the next
        var refreshToken = apiKey.RefreshToken.Value;
        for (var i = 0; i < 2; i++) {
            var renewed = await testInit.AuthenticationClient.RefreshTokenAsync(
                new RefreshTokenRequest { RefreshToken = refreshToken });

            Assert.IsNotNull(renewed.RefreshToken);
            Assert.IsLessThanOrEqualTo(sessionEnd, renewed.AccessToken.ExpirationTime);
            Assert.IsLessThanOrEqualTo(sessionEnd, renewed.RefreshToken.ExpirationTime);

            refreshToken = renewed.RefreshToken.Value;
            var claims = new JwtSecurityTokenHandler().ReadJwtToken(refreshToken).Claims;
            Assert.Contains(x => x.Type == GrayMintClaimTypes.AuthEndTime, claims);
        }
    }

    [TestMethod]
    public async Task Refresh_token_needs_a_sign_in_time()
    {
        using var testInit = await CreateTestInit();
        var user = await testInit.SignUpNewUser(setAsCurrent: false);
        var grayMintAuthentication = testInit.Scope.ServiceProvider.GetRequiredService<GrayMintAuthentication>();
        await Assert.ThrowsAsync<InvalidOperationException>(() => grayMintAuthentication.CreateApiKey(
            new ClaimsIdentity([new Claim(JwtRegisteredClaimNames.Sub, user.UserId)]),
            new ApiKeyOptions { RefreshTokenType = TokenRefreshType.Web }));
    }

    [TestMethod]
    public async Task Refreshing_adds_nothing_to_the_cache()
    {
        using var testInit = await CreateTestInit();
        var apiKey = await testInit.SignUpNewUser(refreshTokenType: RefreshTokenType.Web);

        // two renewals first: the sign-in's refresh token carries no session end, its renewals do
        apiKey = await RenewAndUse(testInit, apiKey);
        apiKey = await RenewAndUse(testInit, apiKey);
        var count = testInit.CountCacheEntries();
        for (var i = 0; i < 5; i++)
            apiKey = await RenewAndUse(testInit, apiKey);

        Assert.AreEqual(count, testInit.CountCacheEntries());
        return;

        // each renewal mints new tokens, which share the entries of the ones before
        static async Task<ApiKey> RenewAndUse(TestInit testInit, ApiKey current)
        {
            Assert.IsNotNull(current.RefreshToken);
            var renewed = await testInit.AuthenticationClient.RefreshTokenAsync(
                new RefreshTokenRequest { RefreshToken = current.RefreshToken.Value });

            testInit.SetApiKey(renewed);
            await testInit.AuthenticationClient.GetCurrentUserAsync();
            return renewed;
        }
    }

    [TestMethod]
    public async Task Roles_of_a_user_without_any_stay_cached()
    {
        using var testInit = await CreateTestInit();
        var apiKey = await testInit.SignUpNewUser();

        // the request's own user holds no role, and that is kept, so their next requests read none
        await testInit.TeamClient.ListCurrentUserResourcesAsync();
        var memoryCache = testInit.WebApp.Services.GetRequiredService<IMemoryCache>();
        Assert.IsTrue(memoryCache.TryGetValue($"graymint:auth:userid:{Guid.Parse(apiKey.UserId)}:user-roles", out _));
    }

    [TestMethod]
    public async Task Token_of_a_deleted_user_leaves_nothing_in_the_cache()
    {
        using var testInit = await CreateTestInit();
        var bot = await testInit.AddNewBot(Roles.AppReader, setAsCurrent: false);
        await testInit.TeamClient.RemoveUserAsync(testInit.AppResourceId, Roles.AppReader.RoleId, bot.UserId);
        var count = testInit.CountCacheEntries();

        // the bot went with its last role; its token is refused and keeps no answer
        testInit.SetApiKey(bot);
        await TestUtil.AssertApiException(HttpStatusCode.Unauthorized,
            testInit.TeamClient.ListCurrentUserResourcesAsync());

        Assert.AreEqual(count, testInit.CountCacheEntries());
    }

    [TestMethod]
    public async Task Google_redirect_takes_no_id_token_of_ours()
    {
        using var testInit = await CreateTestInit();
        var idToken = await testInit.CreateUnregisteredUserIdToken();
        var grayMintAuthentication = testInit.Scope.ServiceProvider.GetRequiredService<GrayMintAuthentication>();
        await Assert.ThrowsAsync<AuthenticationException>(() =>
            grayMintAuthentication.GetSignInRedirectUrl(idToken, Guid.NewGuid().ToString(), TestCt));
    }

    [TestMethod]
    public async Task Provider_caches_follow_the_configured_timeout()
    {
        using var testInit = await CreateTestInit(
            appSettings: new Dictionary<string, string?> { ["Auth:CacheTimeout"] = "00:03:00" });

        var services = testInit.WebApp.Services;
        Assert.AreEqual(TimeSpan.FromMinutes(3),
            services.GetRequiredService<IOptions<UserProviderOptions>>().Value.CacheTimeout);

        Assert.AreEqual(TimeSpan.FromMinutes(3),
            services.GetRequiredService<IOptions<RoleProviderOptions>>().Value.CacheTimeout);
    }

    [TestMethod]
    public async Task Access_time_write_reaches_the_cached_user()
    {
        using var testInit = await CreateTestInit();
        var user = await testInit.UserProvider.Create(new UserCreateRequest { Email = TestInit.NewEmail() }, TestCt);

        // one request caches the user, another writes the time, each in a scope of its own
        using var readScope = testInit.WebApp.Services.CreateScope();
        var readUserProvider = readScope.ServiceProvider.GetRequiredService<IUserProvider>();
        var cachedUser = await readUserProvider.Get(user.UserId, TestCt);
        Assert.IsNull(cachedUser.AccessedTime);

        using var writeScope = testInit.WebApp.Services.CreateScope();
        var writeUserProvider = (UserProvider)writeScope.ServiceProvider.GetRequiredService<IUserProvider>();
        await writeUserProvider.UpdateAccessedTime(user.UserId, TestCt);

        // the cached user takes the written time too, or each request until it expires would write again
        cachedUser = await readUserProvider.Get(user.UserId, TestCt);
        Assert.IsNotNull(cachedUser.AccessedTime);
    }

    [TestMethod]
    public async Task System_api_key_is_off_when_disabled()
    {
        using var testInit = await CreateTestInit(
            appSettings: new Dictionary<string, string?> { ["Auth:AllowSystemApiKey"] = "false" },
            createSystemAdmin: false);

        await TestUtil.AssertApiException(HttpStatusCode.Forbidden,
            testInit.TeamClient.CreateSystemApiKeyAsync(Convert.ToBase64String(testInit.AuthenticationOptions.Secret)));
    }

    [TestMethod]
    public async Task System_api_key_refuses_a_secret_that_is_no_base64()
    {
        using var testInit = await CreateTestInit();
        await TestUtil.AssertApiException(HttpStatusCode.Forbidden,
            testInit.TeamClient.CreateSystemApiKeyAsync("not base64!"));
    }

    [TestMethod]
    public void System_api_key_is_on_in_development_only_unless_set()
    {
        var options = new GrayMintAuthenticationOptions { Secret = [1], Issuer = "local" };
        Assert.IsTrue(options.IsSystemApiKeyAllowed(isDevelopment: true));
        Assert.IsFalse(options.IsSystemApiKeyAllowed(isDevelopment: false));

        options = new GrayMintAuthenticationOptions { Secret = [1], Issuer = "local", AllowSystemApiKey = true };
        Assert.IsTrue(options.IsSystemApiKeyAllowed(isDevelopment: false));
    }

    [TestMethod]
    public async Task System_api_key_is_off_on_staging_unless_set()
    {
        using var testInit = await CreateTestInit(environment: "Staging", createSystemAdmin: false);
        await TestUtil.AssertApiException(HttpStatusCode.Forbidden,
            testInit.TeamClient.CreateSystemApiKeyAsync(Convert.ToBase64String(testInit.AuthenticationOptions.Secret)));
    }

    [TestMethod]
    public void A_required_claim_is_read_by_its_type()
    {
        var claimsIdentity = new ClaimsIdentity([
            new Claim("app_name", "tasks"),
            new Claim(GrayMintClaimTypes.RefreshTokenType, "web")
        ]);

        Assert.AreEqual("tasks", ClaimUtil.GetRequiredClaimString(claimsIdentity, "app_name"));
    }

    [TestMethod]
    public async Task Sign_in_takes_the_phone_its_claims_carry()
    {
        using var testInit = await CreateTestInit();

        // a user whose name is the number the sign-in brings, as the phone was compared with the name
        const string phone = "+15550100";
        var email = $"{Guid.NewGuid()}@example.com";
        await testInit.SignUpNewUser(email, claims: [new Claim(ClaimTypes.Name, phone)]);
        var idToken = await testInit.CreateUnregisteredUserIdToken(email,
            claims: [new Claim(ClaimTypes.Name, phone), new Claim(ClaimTypes.MobilePhone, phone)]);
        testInit.SetApiKey(await testInit.AuthenticationClient.SignInAsync(new SignInRequest { IdToken = idToken }));

        var user = await testInit.AuthenticationClient.GetCurrentUserAsync();
        Assert.AreEqual(phone, user.Phone);
    }

    [TestMethod]
    public async Task A_token_check_keeps_the_cause_of_its_failure()
    {
        using var testInit = await CreateTestInit();
        var tokenValidator = testInit.Scope.ServiceProvider.GetRequiredService<GrayMintTokenValidator>();

        var idTokenError = await Assert.ThrowsAsync<AuthenticationException>(() =>
            tokenValidator.ValidateIdToken("not a token", TestCt));
        Assert.IsNotNull(idTokenError.InnerException);

        var openIdTokenError = await Assert.ThrowsAsync<AuthenticationException>(() =>
            tokenValidator.ValidateOpenIdToken("not a token", TestCt));
        Assert.IsNotNull(openIdTokenError.InnerException);
    }

    [TestMethod]
    public async Task Google_sign_in_without_a_credential_says_so()
    {
        using var testInit = await CreateTestInit();

        using var response = await testInit.HttpClient.PostAsync("/api/authentication/external/google/signin-handler",
            new StringContent("g_csrf_token=x"));
        var body = await response.Content.ReadAsStringAsync();
        Assert.AreEqual(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Contains("Google sent no credential.", body);
    }
}