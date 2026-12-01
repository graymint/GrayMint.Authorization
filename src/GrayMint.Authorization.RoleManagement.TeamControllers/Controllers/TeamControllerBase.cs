using GrayMint.Authorization.Authentications.Dtos;
using GrayMint.Authorization.RoleManagement.Abstractions;
using GrayMint.Authorization.RoleManagement.TeamControllers.Dtos;
using GrayMint.Authorization.RoleManagement.TeamControllers.Services;
using GrayMint.Authorization.UserManagement.Abstractions;
using GrayMint.Common.Generics;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;

namespace GrayMint.Authorization.RoleManagement.TeamControllers.Controllers;

/// <summary>
/// A resource's team: the people and bots with a role on it.
/// </summary>
/// <remarks>
/// A role gives its holder the role's permissions on the resource. Changing the team takes the permission to change
/// it, and an owner's role only an owner can give or take.
/// </remarks>
[Authorize]
[Route("/api/team")]
public abstract class TeamControllerBase<TUser, TUserRole, TRole>(TeamService teamService)
    : ControllerBase
{
    protected abstract TUser ToDto(User user);
    protected abstract TRole ToDto(Role role);
    protected abstract TUserRole ToDto(TeamUserRole user);

    /// <summary>
    /// List the resources you have a role on
    /// </summary>
    /// <remarks>
    /// The roles assigned to you and accepted; not the resources under them, which they reach, and not your
    /// invitations.
    /// </remarks>
    /// <returns>The resources' ids.</returns>
    [Authorize]
    [HttpGet("users/current/resources")]
    public async Task<IEnumerable<string>> ListCurrentUserResources(CancellationToken cancellationToken)
    {
        // the roles assigned to you and accepted, never what you reach through a resource above: an invitation is
        // listed apart (ListCurrentUserInvitations), and a big tree is never walked
        var userId = await teamService.GetUserId(User, cancellationToken);
        var userRoles = await teamService.GetUserRoles(userId: userId, cancellationToken: cancellationToken);
        var resourceIds = userRoles.Items
            .Where(x => x.ConfirmedTime != null)
            .Select(x => x.ResourceId)
            .Distinct();

        return resourceIds;
    }

    /// <summary>
    /// List your permissions on a resource
    /// </summary>
    /// <param name="resourceId">The resource's id.</param>
    /// <param name="cancellationToken">The token to monitor for cancellation requests.</param>
    /// <returns>The permissions your roles there give you.</returns>
    [Authorize]
    [HttpGet("users/current/resources/{resourceId}/permissions")]
    public async Task<IEnumerable<string>> ListCurrentUserPermissions(string resourceId,
        CancellationToken cancellationToken)
    {
        var userId = await teamService.GetUserId(User, cancellationToken);
        var permissions = await teamService.GetUserPermissions(resourceId, userId, cancellationToken);
        return permissions;
    }

    /// <summary>
    /// Give a bot a new API key
    /// </summary>
    /// <remarks>
    /// Its old key stops working at once. It takes the permission to change the team of every resource the bot has a
    /// role on.
    /// </remarks>
    /// <param name="userId">The bot's user id.</param>
    /// <param name="cancellationToken">The token to monitor for cancellation requests.</param>
    /// <returns>The bot's new API key, shown only here.</returns>
    [HttpPost("users/{userId}/bot/reset-api-key")]
    public async Task<ApiKey> ResetBotApiKey(string userId, CancellationToken cancellationToken)
    {
        // a reset racing the bot's add to another resource may hand out a key with that resource's rights: no more
        // than a key reset just before the add gets, as a key acts with the bot's roles wherever it is added
        await VerifyWritePermissionOnBot(userId, cancellationToken);
        var res = await teamService.ResetBotApiKey(userId, cancellationToken);
        return res;
    }

    /// <summary>
    /// Rename a bot
    /// </summary>
    /// <remarks>
    /// It takes the permission to change the team of every resource the bot has a role on.
    /// </remarks>
    /// <param name="userId">The bot's user id.</param>
    /// <param name="updateParam">The bot's new name.</param>
    /// <param name="cancellationToken">The token to monitor for cancellation requests.</param>
    /// <returns>The bot.</returns>
    [HttpPatch("users/{userId}/bot")]
    public async Task<TUser> UpdateBot(string userId, TeamUpdateBotParam updateParam,
        CancellationToken cancellationToken)
    {
        await VerifyWritePermissionOnBot(userId, cancellationToken);
        var user = await teamService.UpdateBot(userId, updateParam, cancellationToken);
        return ToDto(user);
    }


    /// <summary>
    /// List a resource's roles
    /// </summary>
    /// <param name="resourceId">The resource's id.</param>
    /// <returns>The roles a team member can have there.</returns>
    [HttpGet("resources/{resourceId}/roles")]
    public async Task<IEnumerable<TRole>> ListRoles(string resourceId)
    {
        await VerifyReadPermissionOnRole(resourceId);
        var roles = await teamService.GetRoles(ToResourceId(resourceId));
        return roles.Select(ToDto);
    }

    /// <summary>
    /// List a resource's team
    /// </summary>
    /// <remarks>
    /// One item for each role a member has. A person added by email shows only that email until their first request
    /// to the resource.
    /// </remarks>
    /// <param name="resourceId">The resource's id.</param>
    /// <param name="roleId">Only the members with this role.</param>
    /// <param name="userId">Only this user.</param>
    /// <param name="search">Only the users with this id, or whose first name, last name or email starts with it.</param>
    /// <param name="isBot">Only the bots, or only the people.</param>
    /// <param name="recordIndex">How many items to skip.</param>
    /// <param name="recordCount">How many items to return at most.</param>
    /// <param name="cancellationToken">The token to monitor for cancellation requests.</param>
    /// <returns>A page of the team.</returns>
    [HttpGet("resources/{resourceId}/user-roles")]
    public async Task<ListResult<TUserRole>> ListUserRoles(string resourceId,
        string? roleId = null, string? userId = null,
        string? search = null, bool? isBot = null,
        int recordIndex = 0, int? recordCount = null, CancellationToken cancellationToken = default)
    {
        await VerifyReadPermissionOnRole(resourceId);
        var userRoles = await teamService.GetUserRoles(resourceId: ToResourceId(resourceId),
            roleId: roleId, userId: userId,
            search: search, isBot: isBot,
            recordIndex: recordIndex, recordCount: recordCount, cancellationToken: cancellationToken);

        var ret = new ListResult<TUserRole> {
            TotalCount = userRoles.TotalCount,
            Items = userRoles.Items.Select(ToDto).ToArray()
        };

        return ret;
    }

    /// <summary>
    /// Get a team member
    /// </summary>
    /// <param name="resourceId">The resource's id.</param>
    /// <param name="userId">The member's user id.</param>
    /// <param name="cancellationToken">The token to monitor for cancellation requests.</param>
    /// <returns>The member, with their roles on the resource.</returns>
    [HttpGet("resources/{resourceId}/users/{userId}")]
    public async Task<TeamUser<TUser, TRole>> GetUser(string resourceId, string userId,
        CancellationToken cancellationToken)
    {
        await VerifyReadPermissionOnRole(resourceId);
        var userByEmail = await teamService.GetUser(resourceId, userId, cancellationToken);
        var ret = new TeamUser<TUser, TRole> {
            User = ToDto(userByEmail.User),
            Roles = userByEmail.Roles.Select(ToDto).ToArray()
        };

        return ret;
    }

    /// <summary>
    /// Get a team member by their email
    /// </summary>
    /// <param name="resourceId">The resource's id.</param>
    /// <param name="email">The member's email.</param>
    /// <param name="cancellationToken">The token to monitor for cancellation requests.</param>
    /// <returns>The member, with their roles on the resource.</returns>
    [HttpGet("resources/{resourceId}/users/email:{email}")]
    public async Task<TeamUser<TUser, TRole>> GetUserByEmail(string resourceId, string email,
        CancellationToken cancellationToken)
    {
        await VerifyReadPermissionOnRole(resourceId);
        var userByEmail = await teamService.GetUserByEmail(resourceId, email, cancellationToken);
        var ret = new TeamUser<TUser, TRole> {
            User = ToDto(userByEmail.User),
            Roles = userByEmail.Roles.Select(ToDto).ToArray()
        };

        return ret;
    }


    /// <summary>
    /// Add a bot
    /// </summary>
    /// <remarks>
    /// A new bot with the role, for a script or another service to call the API with. The service may not let a bot
    /// have an owner's role.
    /// </remarks>
    /// <param name="resourceId">The resource's id.</param>
    /// <param name="roleId">The bot's role.</param>
    /// <param name="addParam">The bot's name.</param>
    /// <param name="cancellationToken">The token to monitor for cancellation requests.</param>
    /// <returns>The bot's API key, shown only here.</returns>
    [HttpPost("resources/{resourceId}/roles/{roleId}/bots")]
    public async Task<ApiKey> AddNewBot(string resourceId, string roleId, TeamAddBotParam addParam,
        CancellationToken cancellationToken)
    {
        await VerifyWritePermissionOnRole(resourceId, roleId);
        var res = await teamService.AddNewBot(ToResourceId(resourceId), roleId, addParam, cancellationToken);
        return res;
    }

    /// <summary>
    /// Add a person by their email
    /// </summary>
    /// <remarks>
    /// They are invited: the role gives them nothing until they accept it, signed in, and an email with no account gets
    /// one. The team sees only the email until then. The role takes the place of their other roles there, unless the
    /// service lets a member have several; one who accepted a role there, or on a resource above it, needs to accept no
    /// new one.
    /// </remarks>
    /// <param name="resourceId">The resource's id.</param>
    /// <param name="roleId">The role to give.</param>
    /// <param name="email">The person's email.</param>
    /// <param name="addParam">Nothing yet; leave it out.</param>
    /// <param name="cancellationToken">The token to monitor for cancellation requests.</param>
    /// <returns>Their role on the resource.</returns>
    [HttpPost("resources/{resourceId}/roles/{roleId}/users/email:{email}")]
    public async Task<TUserRole> AddUserByEmail(string resourceId, string roleId, string email,
        TeamAddEmailParam? addParam = null, CancellationToken cancellationToken = default)
    {
        _ = addParam; //reserved

        var user = await teamService.FindUserByEmail(email, cancellationToken);
        if (user != null)
            return await AddUser(resourceId, roleId, user.UserId, cancellationToken);

        await VerifyWritePermissionOnRole(resourceId, roleId);
        var res = await teamService.AddUserByEmail(ToResourceId(resourceId), roleId, email, User, cancellationToken);
        return ToDto(res);
    }

    /// <summary>
    /// Give a user a role
    /// </summary>
    /// <remarks>
    /// A person or a bot with an account. A person given it by someone else is invited: the role gives nothing until
    /// they accept it, unless they accepted a role on the resource, or on one above it, before. The role takes the
    /// place of their other roles on the resource, unless the service lets a member have several; it can't take the
    /// resource's last owner. A bot takes the permission to change the team of every resource it has a role on.
    /// </remarks>
    /// <param name="resourceId">The resource's id.</param>
    /// <param name="roleId">The role to give.</param>
    /// <param name="userId">The user's id.</param>
    /// <param name="cancellationToken">The token to monitor for cancellation requests.</param>
    /// <returns>Their role on the resource.</returns>
    [HttpPost("resources/{resourceId}/roles/{roleId}/users/{userId}")]
    public async Task<TUserRole> AddUser(string resourceId, string roleId, string userId,
        CancellationToken cancellationToken)
    {
        // any user may be added to a resource, so the user needs no write check; a bot does, below
        await VerifyWritePermissionOnRole(resourceId, roleId);

        // check write permission on bot; the answers tell no one, a bot out of reach and a person apart, left so:
        // ids are random, so only someone who shared a team with that person knows one, and saw them there
        var user = await teamService.GetUser(userId, cancellationToken);
        if (user.IsBot)
            await VerifyWritePermissionOnBot(userId: userId, cancellationToken: cancellationToken);

        // the caller's rights over the roles the new one replaces are checked on the very roles it removes
        var res = await teamService.AddUser(ToResourceId(resourceId), roleId, userId, User, cancellationToken);
        return ToDto(res);
    }

    /// <summary>
    /// Take a role away from a user
    /// </summary>
    /// <remarks>
    /// Not the resource's last owner's: every resource keeps an accepted owner, on it or on a resource above it. The
    /// last owner makes someone else an owner first, or deletes the resource.
    /// </remarks>
    /// <param name="resourceId">The resource's id.</param>
    /// <param name="roleId">The role to take away.</param>
    /// <param name="userId">The user's id.</param>
    /// <param name="cancellationToken">The token to monitor for cancellation requests.</param>
    [HttpDelete("resources/{resourceId}/roles/{roleId}/users/{userId}")]
    public async Task RemoveUser(string resourceId, string roleId, string userId, CancellationToken cancellationToken)
    {
        await VerifyWritePermissionOnRole(resourceId, roleId);
        await VerifyWritePermissionOnUser(resourceId, userId, cancellationToken);
        await teamService.RemoveUser(ToResourceId(resourceId), roleId, userId, cancellationToken);
    }

    /// <summary>
    /// List your invitations
    /// </summary>
    /// <remarks>
    /// The roles someone gave you that you haven't accepted: each gives you nothing until you accept it.
    /// </remarks>
    /// <param name="cancellationToken">The token to monitor for cancellation requests.</param>
    /// <returns>Your invitations, each a role on a resource.</returns>
    [HttpGet("users/current/invitations")]
    public async Task<IEnumerable<TUserRole>> ListCurrentUserInvitations(CancellationToken cancellationToken)
    {
        var userId = await teamService.GetUserId(User, cancellationToken);
        var invitations = await teamService.GetInvitations(userId, cancellationToken);
        return invitations.Select(x => ToDto(new TeamUserRole {
            ResourceId = x.ResourceId,
            UserId = x.UserId,
            Role = x.Role,
            ConfirmedTime = x.ConfirmedTime,
            User = null
        }));
    }

    /// <summary>
    /// Accept an invitation
    /// </summary>
    /// <remarks>
    /// That role on that resource, as it stands: one changed since you saw it is not found, and you see it again.
    /// </remarks>
    /// <param name="resourceId">The resource's id.</param>
    /// <param name="roleId">The role you were invited to.</param>
    /// <param name="cancellationToken">The token to monitor for cancellation requests.</param>
    /// <returns>Your role on the resource, accepted.</returns>
    [HttpPost("users/current/invitations/{resourceId}/roles/{roleId}/accept")]
    public async Task<TUserRole> AcceptInvitation(string resourceId, string roleId, CancellationToken cancellationToken)
    {
        var userId = await teamService.GetUserId(User, cancellationToken);
        var userRole = await teamService.AcceptInvitation(ToResourceId(resourceId), roleId, userId, cancellationToken);
        return ToDto(new TeamUserRole {
            ResourceId = userRole.ResourceId,
            UserId = userRole.UserId,
            Role = userRole.Role,
            ConfirmedTime = userRole.ConfirmedTime,
            User = null
        });
    }

    /// <summary>
    /// Decline an invitation
    /// </summary>
    /// <remarks>
    /// The invitation goes; a role you accepted on the resource stays.
    /// </remarks>
    /// <param name="resourceId">The resource's id.</param>
    /// <param name="roleId">The role you were invited to.</param>
    /// <param name="cancellationToken">The token to monitor for cancellation requests.</param>
    [HttpDelete("users/current/invitations/{resourceId}/roles/{roleId}")]
    public async Task DeclineInvitation(string resourceId, string roleId, CancellationToken cancellationToken)
    {
        var userId = await teamService.GetUserId(User, cancellationToken);
        await teamService.DeclineInvitation(ToResourceId(resourceId), roleId, userId, cancellationToken);
    }

    /// <summary>
    /// Leave a resource's team
    /// </summary>
    /// <remarks>
    /// Every role you have on it goes. Not for its last owner, who makes someone else an owner first or deletes the
    /// resource; not for the system's roles, which its admins change.
    /// </remarks>
    /// <param name="resourceId">The resource's id.</param>
    /// <param name="cancellationToken">The token to monitor for cancellation requests.</param>
    [HttpDelete("users/current/resources/{resourceId}")]
    public async Task LeaveResource(string resourceId, CancellationToken cancellationToken)
    {
        var userId = await teamService.GetUserId(User, cancellationToken);
        await teamService.LeaveResource(ToResourceId(resourceId), userId, cancellationToken);
    }

    /// <summary>
    /// Get an API key for the service's own administration
    /// </summary>
    /// <remarks>
    /// A new bot with the system role that can change teams, from the service's secret. The service may not allow it.
    /// </remarks>
    /// <param name="secret">The service's secret, as a form field.</param>
    /// <param name="cancellationToken">The token to monitor for cancellation requests.</param>
    /// <returns>The new bot's API key, shown only here.</returns>
    [HttpPost("system/api-key")]
    [AllowAnonymous]
    public async Task<ApiKey> CreateSystemApiKey([FromForm] string secret, CancellationToken cancellationToken)
    {
        var res = await teamService.CreateSystemApiKey(secret, cancellationToken);
        return res;
    }

    private async Task VerifyWritePermissionOnBot(string userId, CancellationToken cancellationToken)
    {
        // one bare 403 for all but a bot in the caller's full reach, so the answer tells nothing of a user out of
        // reach, nor whether a teammate who is no bot belongs elsewhere too
        var userRoles = await teamService.GetUserRoles(userId: userId, cancellationToken: cancellationToken);
        if (userRoles.Items.FirstOrDefault()?.User is not { IsBot: true })
            throw new UnauthorizedAccessException();

        // the caller needs write rights over every resource of the bot
        var resourceIds = userRoles.Items.Select(x => x.ResourceId).Distinct();
        foreach (var resId in resourceIds)
            await teamService.VerifyWritePermissionOnUser(User, resId, userId, cancellationToken);
    }

    private static string ToResourceId(string resourceId)
    {
        return resourceId;
    }

    protected Task VerifyReadPermissionOnRole(string resourceId)
    {
        return teamService.VerifyRoleReadPermission(User, ToResourceId(resourceId));
    }

    protected Task<IReadOnlyList<TeamUserRole>> VerifyWritePermissionOnUser(string resourceId, string userId,
        CancellationToken cancellationToken)
    {
        return teamService.VerifyWritePermissionOnUser(User, ToResourceId(resourceId), userId, cancellationToken);
    }

    protected Task VerifyWritePermissionOnRole(string resourceId, string roleId)
    {
        return teamService.VerifyWritePermissionOnRole(User, ToResourceId(resourceId), roleId);
    }

    protected string GetRootResourceId()
    {
        return teamService.GetRootResourceId();
    }
}

public abstract class TeamControllerBase(TeamService teamService)
    : TeamControllerBase<User, TeamUserRole, Role>(teamService)
{
    protected override User ToDto(User user) => user;
    protected override Role ToDto(Role role) => role;
    protected override TeamUserRole ToDto(TeamUserRole userRole) => userRole;
}