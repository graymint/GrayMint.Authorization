using System.Net;
using GrayMint.Authorization.Test.MicroserviceSample.Client;
using GrayMint.Authorization.Test.MicroServiceTest.Helper;
using GrayMint.Common.Utils;

namespace GrayMint.Authorization.Test.MicroServiceTest.Tests;

[TestClass]
public class ItemAccessTest : TestBase
{
    [TestMethod]
    public async Task Create_an_item_by_App_writer()
    {
        using var testInit = await CreateTestInit();
        var apiKey = await testInit.AuthorizationClient.ResetUserApiKeyAsync(testInit.AppId.ToString());
        testInit.SetApiKey(apiKey);
        var item = await testInit.ItemsClient.CreateAsync(testInit.AppId);
        await testInit.ItemsClient.GetAsync(testInit.AppId, item.ItemId);
    }

    [TestMethod]
    public async Task Fail_unauthenticated()
    {
        using var testInit = await CreateTestInit();
        testInit.SetApiKey(new ApiKey {
            AccessToken = new Token {
                Scheme = "Bearer",
                Value = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
            }
        });

        await TestUtil.AssertApiException(
            HttpStatusCode.Unauthorized,
            testInit.ItemsClient.CreateAsync(testInit.AppId));
    }


    [TestMethod]
    public async Task Fail_create_an_item_by_wrong_App_writer()
    {
        using var testInit = await CreateTestInit();

        // a second app in the same host, so its writer key is valid but belongs to the wrong app
        var app2 = await testInit.AppsClient.CreateAppAsync(new AppCreateRequest { AppName = Guid.NewGuid().ToString() });

        var apiKey1 = await testInit.AuthorizationClient.ResetUserApiKeyAsync(testInit.AppId.ToString());
        var apiKey2 = await testInit.AuthorizationClient.ResetUserApiKeyAsync(app2.AppId.ToString());
        testInit.SetApiKey(apiKey1);
        var item = await testInit.ItemsClient.CreateAsync(testInit.AppId);
        await testInit.ItemsClient.GetAsync(testInit.AppId, item.ItemId);

        // try with an app write belong to other app
        testInit.SetApiKey(apiKey2);
        await TestUtil.AssertApiException(HttpStatusCode.Forbidden,
            testInit.ItemsClient.GetAsync(testInit.AppId, item.ItemId));
    }

    [TestMethod]
    public async Task Fail_after_user_resetting_its_key()
    {
        using var testInit = await CreateTestInit();

        var apiKey = await testInit.AuthorizationClient.ResetUserApiKeyAsync(testInit.AppId.ToString());
        testInit.SetApiKey(apiKey);
        var item = await testInit.ItemsClient.CreateAsync(testInit.AppId);
        await testInit.ItemsClient.GetAsync(testInit.AppId, item.ItemId);
        await testInit.AuthorizationClient.ResetCurrentUserApiKeyAsync();

        // try with an app write belong to other app
        await TestUtil.AssertApiException(HttpStatusCode.Unauthorized,
            testInit.ItemsClient.GetAsync(testInit.AppId, item.ItemId));
    }

    [TestMethod]
    public async Task An_items_update_is_kept()
    {
        using var testInit = await CreateTestInit();
        var apiKey = await testInit.AuthorizationClient.ResetUserApiKeyAsync(testInit.AppId.ToString());
        testInit.SetApiKey(apiKey);
        var item = await testInit.ItemsClient.CreateAsync(testInit.AppId);

        var itemName = Guid.NewGuid().ToString();
        await testInit.ItemsClient.UpdateAsync(testInit.AppId, item.ItemId, new ItemUpdateRequest { ItemName = itemName });

        var stored = await testInit.ItemsClient.GetAsync(testInit.AppId, item.ItemId);
        Assert.AreEqual(itemName, stored.ItemName);
    }
}