using GrayMint.Authorization.Abstractions;
using GrayMint.Authorization.RoleManagement.Abstractions;
using GrayMint.Authorization.RoleManagement.ResourceProviders.Dtos;
using GrayMint.Authorization.RoleManagement.RoleProviders;
using GrayMint.Authorization.RoleManagement.RoleProviders.Dtos;
using GrayMint.Authorization.RoleManagement.RoleProviders.Persistence;
using GrayMint.Authorization.RoleManagement.TeamControllers.Services;
using GrayMint.Authorization.Test.WebApiSample.Security;
using GrayMint.Authorization.Test.WebApiSampleTest.Helper;
using GrayMint.Authorization.UserManagement.Abstractions;
using GrayMint.Common.Exceptions;
using GrayMint.Common.Utils;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using ApiKey = GrayMint.Authorization.Test.WebApiSample.Client.ApiKey;

namespace GrayMint.Authorization.Test.WebApiSampleTest.Tests;

// A role a person is given by someone else is an invitation, which gives nothing until they accept it; and every resource
// keeps an accepted owner, on it or on a resource above it.
[TestClass]
public class InvitationTest : TestBase
{
    [TestMethod]
    public async Task Invitation_gives_nothing_until_accepted()
    {
        using var testInit = await CreateTestInit();
        var email = TestInit.NewEmail();
        var personApiKey = await testInit.SignUpNewUser(email, setAsCurrent: false);
        await testInit.TeamClient.AddUserByEmailAsync(testInit.AppResourceId, Roles.AppReader.RoleId, email);

        testInit.SetApiKey(personApiKey);
        var invitation = (await testInit.TeamClient.ListCurrentUserInvitationsAsync()).Single();
        Assert.AreEqual(testInit.AppResourceId, invitation.ResourceId);
        Assert.AreEqual(Roles.AppReader.RoleId, invitation.Role.RoleId);
        Assert.IsEmpty(await testInit.TeamClient.ListCurrentUserPermissionsAsync(testInit.AppResourceId));
        Assert.DoesNotContain(testInit.AppResourceId, await testInit.TeamClient.ListCurrentUserResourcesAsync());

        await testInit.TeamClient.AcceptInvitationAsync(testInit.AppResourceId, Roles.AppReader.RoleId);
        Assert.IsEmpty(await testInit.TeamClient.ListCurrentUserInvitationsAsync());
        Assert.IsNotEmpty(await testInit.TeamClient.ListCurrentUserPermissionsAsync(testInit.AppResourceId));
        Assert.Contains(testInit.AppResourceId, await testInit.TeamClient.ListCurrentUserResourcesAsync());
    }

    // Of two requests that accept it at once, in one process or two, the later one finds no invitation; the role that its process
    // remembers as one gives its permissions at that very request.
    [TestMethod]
    public async Task Invitation_accepted_elsewhere_gives_at_once()
    {
        using var testInit = await CreateTestInit();
        var user = await testInit.UserProvider.Create(new UserCreateRequest { Email = TestInit.NewEmail() }, TestCt);
        var services = testInit.Scope.ServiceProvider;
        var roleProvider = services.GetRequiredService<IRoleProvider>();
        await roleProvider.AddUserRole(testInit.AppResourceId, Roles.AppReader.RoleId, user.UserId, isAccepted: false, TestCt);
        Assert.IsEmpty(await roleProvider.GetUserPermissions(testInit.AppResourceId, user.UserId, TestCt));

        await using var otherScope = testInit.WebApp.Services.CreateAsyncScope();
        using var otherCache = new MemoryCache(new MemoryCacheOptions());
        var otherProvider = new RoleProvider(otherScope.ServiceProvider.GetRequiredService<RoleDbContext>(),
            new UserAuthorizationCache(otherCache), services.GetRequiredService<IRoleResourceProvider>(),
            services.GetRequiredService<IOptions<RoleProviderOptions>>());

        Assert.IsNotNull(await otherProvider.AcceptUserRole(testInit.AppResourceId, Roles.AppReader.RoleId, user.UserId, TestCt));
        Assert.IsNull(await roleProvider.AcceptUserRole(testInit.AppResourceId, Roles.AppReader.RoleId, user.UserId, TestCt));
        Assert.IsNotEmpty(await roleProvider.GetUserPermissions(testInit.AppResourceId, user.UserId, TestCt));
    }

    // A request that read the user's roles before another one accepted the invitation reads them again as they are, once what is
    // remembered is dropped: kept as it read them first, they would be every request's.
    [TestMethod]
    public async Task Roles_read_again_in_one_request_are_as_they_are_now()
    {
        using var testInit = await CreateTestInit();
        var user = await testInit.UserProvider.Create(new UserCreateRequest { Email = TestInit.NewEmail() }, TestCt);
        var services = testInit.Scope.ServiceProvider;
        var roleProvider = services.GetRequiredService<IRoleProvider>();
        await roleProvider.AddUserRole(testInit.AppResourceId, Roles.AppReader.RoleId, user.UserId, isAccepted: false, TestCt);
        var criteria = new UserRoleCriteria { UserId = user.UserId };
        await using var requestScope = testInit.WebApp.Services.CreateAsyncScope();
        var requestProvider = requestScope.ServiceProvider.GetRequiredService<IRoleProvider>();
        Assert.IsNull((await requestProvider.GetUserRoles(criteria, TestCt)).Single().ConfirmedTime);

        await roleProvider.AcceptUserRole(testInit.AppResourceId, Roles.AppReader.RoleId, user.UserId, TestCt);
        Assert.IsNotNull((await requestProvider.GetUserRoles(criteria, TestCt)).Single().ConfirmedTime);
        Assert.IsNotEmpty(await requestProvider.GetUserPermissions(testInit.AppResourceId, user.UserId, TestCt));
    }

    [TestMethod]
    public async Task Decline_takes_the_invitation_only()
    {
        using var testInit = await CreateTestInit();
        var email = TestInit.NewEmail();
        var personApiKey = await testInit.SignUpNewUser(email, setAsCurrent: false);
        await testInit.TeamClient.AddUserByEmailAsync(testInit.AppResourceId, Roles.AppReader.RoleId, email);

        // declined, the invitation goes, and the person who signed up keeps the account
        testInit.SetApiKey(personApiKey);
        await testInit.TeamClient.DeclineInvitationAsync(testInit.AppResourceId, Roles.AppReader.RoleId);
        Assert.IsEmpty(await testInit.TeamClient.ListCurrentUserInvitationsAsync());
        Assert.IsNotNull(await testInit.UserProvider.FindById(personApiKey.UserId, TestCt));

        // a role they accepted is no invitation: declining it finds nothing, and it stays
        testInit.SetApiKey(testInit.SystemAdminApiKey);
        await testInit.TeamClient.AddUserByEmailAsync(testInit.AppResourceId, Roles.AppReader.RoleId, email);
        testInit.SetApiKey(personApiKey);
        await testInit.TeamClient.AcceptInvitationAsync(testInit.AppResourceId, Roles.AppReader.RoleId);
        await TestUtil.AssertApiException<NotExistsException>(
            testInit.TeamClient.DeclineInvitationAsync(testInit.AppResourceId, Roles.AppReader.RoleId));

        Assert.IsNotEmpty(await testInit.TeamClient.ListCurrentUserPermissionsAsync(testInit.AppResourceId));
    }

    [TestMethod]
    public async Task Changed_invitation_is_not_accepted_by_the_answer_to_the_old_one()
    {
        using var testInit = await CreateTestInit();
        var email = TestInit.NewEmail();
        var personApiKey = await testInit.SignUpNewUser(email, setAsCurrent: false);
        await testInit.TeamClient.AddUserByEmailAsync(testInit.AppResourceId, Roles.AppReader.RoleId, email);
        await testInit.TeamClient.AddUserByEmailAsync(testInit.AppResourceId, Roles.AppWriter.RoleId, email);

        testInit.SetApiKey(personApiKey);
        await TestUtil.AssertApiException<NotExistsException>(
            testInit.TeamClient.AcceptInvitationAsync(testInit.AppResourceId, Roles.AppReader.RoleId));

        var invitation = (await testInit.TeamClient.ListCurrentUserInvitationsAsync()).Single();
        Assert.AreEqual(Roles.AppWriter.RoleId, invitation.Role.RoleId);
    }

    [TestMethod]
    public async Task Role_on_a_team_the_person_joined_or_under_it_needs_no_answer()
    {
        using var testInit = await CreateTestInit(useResourceProvider: true);
        var parent = await AddResource(testInit, null);
        var child = await AddResource(testInit, parent.ResourceId);
        var person = await AddAcceptedPerson(testInit, parent.ResourceId, Roles.AppReader);

        // a promotion on the team they joined, and a role on a resource under it, are theirs at once
        var email = await GetEmail(testInit, person.UserId);
        await testInit.TeamClient.AddUserByEmailAsync(parent.ResourceId, Roles.AppWriter.RoleId, email);
        await testInit.TeamClient.AddUserByEmailAsync(child.ResourceId, Roles.AppAdmin.RoleId, email);

        testInit.SetApiKey(person);
        Assert.IsEmpty(await testInit.TeamClient.ListCurrentUserInvitationsAsync());
        Assert.IsNotEmpty(await testInit.TeamClient.ListCurrentUserPermissionsAsync(child.ResourceId));
    }

    [TestMethod]
    public async Task Role_above_a_joined_team_or_a_system_role_waits_for_an_answer()
    {
        using var testInit = await CreateTestInit(useResourceProvider: true);
        var parent = await AddResource(testInit, null);
        var child = await AddResource(testInit, parent.ResourceId);

        // a member of the resource below has not joined the one above it
        var member = await AddAcceptedPerson(testInit, child.ResourceId, Roles.AppReader);
        var memberEmail = await GetEmail(testInit, member.UserId);
        await testInit.TeamClient.AddUserByEmailAsync(parent.ResourceId, Roles.AppReader.RoleId, memberEmail);

        // and the root is no team: a system role is no membership of an app
        var systemReader = await AddAcceptedPerson(testInit, TestInit.RootResourceId, Roles.SystemReader);
        var systemReaderEmail = await GetEmail(testInit, systemReader.UserId);
        await testInit.TeamClient.AddUserByEmailAsync(testInit.AppResourceId, Roles.AppReader.RoleId,
            systemReaderEmail);

        testInit.SetApiKey(member);
        Assert.HasCount(1, await testInit.TeamClient.ListCurrentUserInvitationsAsync());
        testInit.SetApiKey(systemReader);
        Assert.HasCount(1, await testInit.TeamClient.ListCurrentUserInvitationsAsync());
    }

    [TestMethod]
    public async Task Role_a_person_gives_themselves_needs_no_answer()
    {
        using var testInit = await CreateTestInit();
        var systemAdmin = await AddAcceptedPerson(testInit, TestInit.RootResourceId, Roles.SystemAdmin);

        testInit.SetApiKey(systemAdmin);
        await testInit.TeamClient.AddUserAsync(testInit.AppResourceId, Roles.AppReader.RoleId, systemAdmin.UserId);
        Assert.IsEmpty(await testInit.TeamClient.ListCurrentUserInvitationsAsync());
        Assert.Contains(testInit.AppResourceId, await testInit.TeamClient.ListCurrentUserResourcesAsync());
    }

    [TestMethod]
    public async Task Last_owner_can_not_leave_or_be_removed()
    {
        using var testInit = await CreateTestInit();
        var ownerA = await AddAcceptedPerson(testInit, testInit.AppResourceId, Roles.AppOwner);
        await TestUtil.AssertApiException<InvalidOperationException>(
            testInit.TeamClient.RemoveUserAsync(testInit.AppResourceId, Roles.AppOwner.RoleId, ownerA.UserId));

        testInit.SetApiKey(ownerA);
        await TestUtil.AssertApiException<InvalidOperationException>(
            testInit.TeamClient.LeaveResourceAsync(testInit.AppResourceId));

        // an invitation to own it counts for nothing until it is accepted
        var emailB = TestInit.NewEmail();
        var ownerB = await testInit.SignUpNewUser(emailB, setAsCurrent: false);
        testInit.SetApiKey(testInit.SystemAdminApiKey);
        await testInit.TeamClient.AddUserByEmailAsync(testInit.AppResourceId, Roles.AppOwner.RoleId, emailB);
        testInit.SetApiKey(ownerA);
        await TestUtil.AssertApiException<InvalidOperationException>(
            testInit.TeamClient.LeaveResourceAsync(testInit.AppResourceId));

        // accepted, it does: the first owner leaves, and the second is the last one now
        testInit.SetApiKey(ownerB);
        await testInit.TeamClient.AcceptInvitationAsync(testInit.AppResourceId, Roles.AppOwner.RoleId);
        testInit.SetApiKey(ownerA);
        await testInit.TeamClient.LeaveResourceAsync(testInit.AppResourceId);
        testInit.SetApiKey(ownerB);
        await TestUtil.AssertApiException<InvalidOperationException>(
            testInit.TeamClient.LeaveResourceAsync(testInit.AppResourceId));
    }

    [TestMethod]
    public async Task Last_owner_is_not_demoted()
    {
        using var testInit = await CreateTestInit();
        var owner = await AddAcceptedPerson(testInit, testInit.AppResourceId, Roles.AppOwner);

        await TestUtil.AssertApiException<InvalidOperationException>(
            testInit.TeamClient.AddUserAsync(testInit.AppResourceId, Roles.AppReader.RoleId, owner.UserId));

        var userRoles = await testInit.TeamClient.ListUserRolesAsync(testInit.AppResourceId, userId: owner.UserId);
        Assert.AreEqual(Roles.AppOwner.RoleId, userRoles.Items.Single().Role.RoleId);
    }

    [TestMethod]
    public async Task Owner_above_keeps_the_resource()
    {
        using var testInit = await CreateTestInit(useResourceProvider: true);
        var parent = await AddResource(testInit, null);
        var child = await AddResource(testInit, parent.ResourceId);
        await AddAcceptedPerson(testInit, parent.ResourceId, Roles.AppOwner);
        var childOwner = await AddAcceptedPerson(testInit, child.ResourceId, Roles.AppOwner);

        testInit.SetApiKey(childOwner);
        await testInit.TeamClient.LeaveResourceAsync(child.ResourceId);
        Assert.DoesNotContain(child.ResourceId, await testInit.TeamClient.ListCurrentUserResourcesAsync());
    }

    [TestMethod]
    public async Task System_role_is_not_left()
    {
        using var testInit = await CreateTestInit();
        var person = await AddAcceptedPerson(testInit, TestInit.RootResourceId, Roles.SystemReader);

        testInit.SetApiKey(person);
        await TestUtil.AssertApiException<InvalidOperationException>(
            testInit.TeamClient.LeaveResourceAsync(TestInit.RootResourceId));
    }

    [TestMethod]
    public async Task Deleting_a_user_takes_their_roles_but_not_a_last_owner()
    {
        using var testInit = await CreateTestInit();
        var owner = await AddAcceptedPerson(testInit, testInit.AppResourceId, Roles.AppOwner);
        var reader = await AddAcceptedPerson(testInit, testInit.AppResourceId, Roles.AppReader);
        var teamService = testInit.Scope.ServiceProvider.GetRequiredService<TeamService>();

        await Assert.ThrowsAsync<InvalidOperationException>(() => teamService.DeleteUser(owner.UserId, TestCt));
        var ownerRoles = await testInit.TeamClient.ListUserRolesAsync(testInit.AppResourceId, userId: owner.UserId);
        Assert.HasCount(1, ownerRoles.Items, "refused, nothing of the owner's is removed");

        await teamService.DeleteUser(reader.UserId, TestCt);
        var roleProvider = testInit.Scope.ServiceProvider.GetRequiredService<IRoleProvider>();
        var readerRoles = await roleProvider.GetUserRoles(new UserRoleCriteria { UserId = reader.UserId }, TestCt);
        Assert.IsEmpty(readerRoles);
    }

    // a person signed up with an email, so their account has one
    private async Task<string> GetEmail(TestInit testInit, string userId)
    {
        return (await testInit.UserProvider.Get(userId, TestCt)).Email
               ?? throw new InvalidOperationException("The person signed up with no email.");
    }

    [TestMethod]
    public async Task Last_owner_who_leaves_loses_none_of_their_roles()
    {
        using var testInit = await CreateTestInit(allowUserMultiRole: true);
        var owner = await AddAcceptedPerson(testInit, testInit.AppResourceId, Roles.AppOwner);
        await testInit.TeamClient.AddUserAsync(testInit.AppResourceId, Roles.AppReader.RoleId, owner.UserId);

        // the change is whole or nothing: the reader's role does not go while the owner's stays
        testInit.SetApiKey(owner);
        await TestUtil.AssertApiException<InvalidOperationException>(
            testInit.TeamClient.LeaveResourceAsync(testInit.AppResourceId));

        testInit.SetApiKey(testInit.SystemAdminApiKey);
        var ownerRoles = await testInit.TeamClient.ListUserRolesAsync(testInit.AppResourceId, userId: owner.UserId);
        Assert.HasCount(2, ownerRoles.Items);
    }

    [TestMethod]
    public async Task Owner_rule_holds_however_the_role_id_is_written()
    {
        using var testInit = await CreateTestInit();
        var owner = await AddAcceptedPerson(testInit, testInit.AppResourceId, Roles.AppOwner);
        var teamService = testInit.Scope.ServiceProvider.GetRequiredService<TeamService>();

        var otherForm = Guid.Parse(Roles.AppOwner.RoleId).ToString("N").ToLowerInvariant();
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            teamService.RemoveUser(testInit.AppResourceId, otherForm, owner.UserId, TestCt));
    }

    private async Task<Resource> AddResource(TestInit testInit, string? parentResourceId)
    {
        return await testInit.ResourceProvider.Add(new Resource {
            ResourceId = Guid.NewGuid().ToString(),
            ParentResourceId = parentResourceId
        }, TestCt);
    }

    // a person who signed up, was given the role by the system admin and accepted it; the system admin calls again after
    private static async Task<ApiKey> AddAcceptedPerson(TestInit testInit, string resourceId, GmRole role)
    {
        var email = TestInit.NewEmail();
        var apiKey = await testInit.SignUpNewUser(email, setAsCurrent: false);
        await testInit.TeamClient.AddUserByEmailAsync(resourceId, role.RoleId, email);

        testInit.SetApiKey(apiKey);
        await testInit.TeamClient.AcceptInvitationAsync(resourceId, role.RoleId);
        testInit.SetApiKey(testInit.SystemAdminApiKey);
        return apiKey;
    }
}
