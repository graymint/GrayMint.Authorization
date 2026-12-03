using System.Net;
using GrayMint.Authorization.Test.WebApiSample;
using GrayMint.Authorization.Test.WebApiSample.Client;
using GrayMint.Authorization.Test.WebApiSampleTest.Helper;
using GrayMint.Common.Utils;
using Microsoft.AspNetCore.Mvc.ApiExplorer;
using Microsoft.AspNetCore.Mvc.Controllers;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;

namespace GrayMint.Authorization.Test.WebApiSampleTest.Tests;

// The sign-in endpoints are an app's own call (AddGrayMintAuthenticationController): an app on
// AddGrayMintCommonAuthorizationForApp alone has none of them, whatever another app in the same process asked for.
[TestClass]
public class AuthenticationControllerTest : TestBase
{
    // every app that asks for sign-in has these; Google's two and a user's own API key depend on its settings
    // (AuthenticationActionTest)
    private static readonly string[] SignInEndpoints = [
        "GET api/authentication/current",
        "POST api/authentication/current/signout-all",
        "POST api/authentication/signin",
        "POST api/authentication/signup",
        "POST api/authentication/refresh-token"
    ];

    private static readonly string[] SignInActions = ["GetCurrentUser", "SignOutAll", "SignIn", "SignUp", "RefreshToken"];

    [TestMethod]
    public async Task Only_an_app_that_asks_for_them_has_the_sign_in_endpoints()
    {
        // both at once, in one process
        using var withSignIn = await CreateTestInit();
        using var withoutSignIn = await CreateTestInit(new Dictionary<string, string?> {
            ["App:SignIn"] = nameof(SignInRegistration.None)
        });

        // in its routes and in its API description
        CollectionAssert.IsSubsetOf(SignInActions, MappedSignInActions(withSignIn));
        CollectionAssert.IsSubsetOf(SignInEndpoints, ApiEndpoints(withSignIn));
        Assert.IsEmpty(MappedSignInActions(withoutSignIn), "MVC maps none of its actions.");
        Assert.DoesNotContain(x => x.Contains(" api/authentication/", StringComparison.OrdinalIgnoreCase),
            ApiEndpoints(withoutSignIn), "None is in its API description.");

        // nothing answers there, for its signed-in system admin or for anyone
        var client = withoutSignIn.AuthenticationClient;
        await TestUtil.AssertApiException(HttpStatusCode.NotFound, client.GetCurrentUserAsync(TestCt));
        await TestUtil.AssertApiException(HttpStatusCode.NotFound, client.SignOutAllAsync(TestCt));
        await TestUtil.AssertApiException(HttpStatusCode.NotFound,
            client.SignInAsync(new SignInRequest { IdToken = "id-token" }, TestCt));
        await TestUtil.AssertApiException(HttpStatusCode.NotFound,
            client.SignUpAsync(new SignUpRequest { IdToken = "id-token" }, TestCt));
        await TestUtil.AssertApiException(HttpStatusCode.NotFound,
            client.RefreshTokenAsync(new RefreshTokenRequest { RefreshToken = "refresh-token" }, TestCt));

        // while the other signs people up and in
        await withSignIn.SignUpNewUser();
        var user = await withSignIn.AuthenticationClient.GetCurrentUserAsync(TestCt);
        Assert.IsFalse(string.IsNullOrEmpty(user.Email));
    }

    [TestMethod]
    public async Task Sign_in_works_when_asked_for_before_MVC_is_set_up()
    {
        // the app's own controllers are there too: its system admin was made through its team controller
        using var testInit = await CreateTestInit(new Dictionary<string, string?> {
            ["App:SignIn"] = nameof(SignInRegistration.BeforeMvc)
        });

        CollectionAssert.IsSubsetOf(SignInActions, MappedSignInActions(testInit));
        await testInit.SignUpNewUser();
        var user = await testInit.AuthenticationClient.GetCurrentUserAsync(TestCt);
        Assert.IsFalse(string.IsNullOrEmpty(user.Email));
    }

    [TestMethod]
    public async Task Sign_in_works_where_controllers_come_from_DI()
    {
        // AddControllersAsServices, called before the sign-in controller is added, registers only the controllers
        // known then
        using var testInit = await CreateTestInit(new Dictionary<string, string?> {
            ["App:UseControllersAsServices"] = "true"
        });

        await testInit.SignUpNewUser();
        var user = await testInit.AuthenticationClient.GetCurrentUserAsync(TestCt);
        Assert.IsFalse(string.IsNullOrEmpty(user.Email));
    }

    // the actions MVC mapped from GrayMint's sign-in controller, whether or not the API description shows them
    private static string[] MappedSignInActions(TestInit testInit) =>
        testInit.WebApp.Services.GetRequiredService<EndpointDataSource>().Endpoints
            .Select(x => x.Metadata.GetMetadata<ControllerActionDescriptor>())
            .Where(x => x?.ControllerTypeInfo.FullName ==
                        "GrayMint.Authorization.Authentications.Controllers.Controllers.AuthenticationController")
            .Select(x => x!.ActionName)
            .ToArray();

    private static string[] ApiEndpoints(TestInit testInit) =>
        testInit.WebApp.Services.GetRequiredService<IApiDescriptionGroupCollectionProvider>()
            .ApiDescriptionGroups.Items
            .SelectMany(x => x.Items)
            .Select(x => $"{x.HttpMethod} {x.RelativePath}")
            .ToArray();
}
