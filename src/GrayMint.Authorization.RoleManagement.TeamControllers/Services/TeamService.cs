using System.Security.Claims;
using GrayMint.Authorization.Abstractions;
using GrayMint.Authorization.Abstractions.Exceptions;
using GrayMint.Authorization.Authentications;
using GrayMint.Authorization.Authentications.Dtos;
using GrayMint.Authorization.Authentications.Utils;
using GrayMint.Authorization.PermissionAuthorizations;
using GrayMint.Authorization.RoleManagement.Abstractions;
using GrayMint.Authorization.RoleManagement.TeamControllers.Dtos;
using GrayMint.Authorization.RoleManagement.TeamControllers.Security;
using GrayMint.Authorization.UserManagement.Abstractions;
using GrayMint.Common.Exceptions;
using GrayMint.Common.Generics;
using Microsoft.AspNetCore.Authorization;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.JsonWebTokens;

namespace GrayMint.Authorization.RoleManagement.TeamControllers.Services;

public class TeamService(
    IRoleProvider roleProvider,
    IUserProvider userProvider,
    IAuthorizationProvider authorizationProvider,
    IOptions<TeamControllerOptions> teamControllersOptions,
    IOptions<GrayMintAuthenticationOptions> authenticationOptions,
    GrayMintAuthentication grayMintAuthentication,
    IAuthorizationService authorizationService,
    IHostEnvironment hostEnvironment)
{
    private readonly GrayMintAuthenticationOptions _authenticationOptions = authenticationOptions.Value;
    private readonly TeamControllerOptions _teamControllersOptions = teamControllersOptions.Value;

    public async Task<bool> IsResourceOwnerRole(string resourceId, string roleId)
    {
        // the system resource has no owner
        if (resourceId == GetRootResourceId())
            return false;

        var permissions = await roleProvider.GetRolePermissions(resourceId, roleId);
        return permissions.Contains(RolePermissions.RoleWriteOwner);
    }

    public async Task<User> UpdateBot(string userId, TeamUpdateBotParam updateParam,
        CancellationToken cancellationToken)
    {
        var user = await userProvider.Update(userId, new UserUpdateRequest {
            FirstName = updateParam.Name
        }, cancellationToken);

        return HideInternalFields(user);
    }

    // teammates see a user's profile, never the token revocation code or the app's own notes on them, nor when a
    // person last used the account, which tells of their other teams too; a bot's shows, as a bot is the team's own
    private static User HideInternalFields(User user)
    {
        var ret = user.Clone();
        ret.AuthorizationCode = null;
        ret.Description = null;
        ret.ExData = null;
        if (!ret.IsBot)
            ret.AccessedTime = null;

        return ret;
    }

    // a person shows on a resource's team by the email they were added by until their first request to it,
    // so adding an email tells no one whether it has an account, or anything of its profile
    private static User HideProfile(User user)
    {
        var ret = HideInternalFields(user);
        ret.Name = null;
        ret.FirstName = null;
        ret.LastName = null;
        ret.PictureUrl = null;
        ret.Phone = null;
        ret.CreatedTime = default;
        ret.AccessedTime = null;
        ret.IsDisabled = false;
        ret.IsEmailVerified = false;
        ret.IsPhoneVerified = false;
        return ret;
    }

    // takes the user's own roles on the resource; a bot is the team's own, so it always shows
    private static bool IsProfileHidden(User user, IEnumerable<UserRole> userRoles)
    {
        var roles = userRoles.ToArray();
        return !user.IsBot && roles.Length > 0 && roles.All(x => x.ConfirmedTime == null);
    }

    // a hidden profile is found only by what shows of it: its email or id
    private static bool MatchesHiddenProfile(User user, string? search, string? firstName, string? lastName)
    {
        if (firstName != null || lastName != null)
            return false;

        search = search?.Trim();
        return string.IsNullOrEmpty(search) ||
               user.Email?.StartsWith(search, StringComparison.OrdinalIgnoreCase) == true ||
               (Guid.TryParse(search, out var searchGuid) && Guid.TryParse(user.UserId, out var userGuid) &&
                searchGuid == userGuid);
    }

    public async Task<ApiKey> AddNewBot(string resourceId, string roleId, TeamAddBotParam addParam,
        CancellationToken cancellationToken)
    {
        if (!_teamControllersOptions.AllowBotAppOwner && await IsResourceOwnerRole(resourceId, roleId))
            throw new InvalidOperationException("Bot can not be an owner.");

        var email = $"{Guid.NewGuid()}@bot.local";
        var user = await userProvider.Create(new UserCreateRequest {
            Email = email,
            FirstName = addParam.Name,
            IsBot = true
        }, cancellationToken);

        // a bot is the team's own, with no one to accept for it
        await roleProvider.AddUserRole(roleId: roleId, userId: user.UserId, resourceId: resourceId, isAccepted: true,
            cancellationToken: cancellationToken);

        var claimIdentity = new ClaimsIdentity([new Claim(JwtRegisteredClaimNames.Sub, user.UserId)]);
        var apiKey = await grayMintAuthentication
            .CreateApiKey(claimIdentity, new ApiKeyOptions {
                ValidateOptions = new ValidateOptions {
                    ValidateSubject = true,
                    ValidateAuthCode = true
                },
                AccessTokenExpirationTime = JwtUtil.UtcNow.AddYears(13)
            }, cancellationToken);

        return apiKey;
    }

    public async Task<ApiKey> ResetBotApiKey(string userId, CancellationToken cancellationToken)
    {
        var user = await userProvider.Get(userId, cancellationToken);

        if (!user.IsBot)
            throw new UnauthorizedAccessException("User ApiKey is not enabled.");

        await userProvider.ResetAuthorizationCode(user.UserId, cancellationToken);

        var claimIdentity = new ClaimsIdentity([new Claim(JwtRegisteredClaimNames.Sub, user.UserId)]);
        var apiKey = await grayMintAuthentication
            .CreateApiKey(claimIdentity, new ApiKeyOptions {
                AccessTokenExpirationTime = JwtUtil.UtcNow.AddYears(13)
            }, cancellationToken);

        return apiKey;
    }

    // The person is invited: the role gives nothing until they accept it, signed in (AcceptInvitation), so no email
    // server is needed; their profile stays hidden from the team until then.
    public async Task<TeamUserRole> AddUserByEmail(string resourceId, string roleId, string email,
        ClaimsPrincipal? caller = null, CancellationToken cancellationToken = default)
    {
        // a role the resource can't hold fails before an account is made for the email
        var roles = await roleProvider.GetRoles(resourceId);
        if (roles.All(x => x.RoleId != roleId))
            throw new InvalidOperationException("This role can not be added on this resource.");

        email = NormalizeEmail(email);
        var user = await userProvider.FindByEmail(email, cancellationToken);
        user ??= await userProvider.Create(new UserCreateRequest { Email = email }, cancellationToken);
        return await AddUser(resourceId, roleId, user.UserId, caller, cancellationToken);
    }

    // Takes away the user's other roles on the resource unless AllowUserMultiRole; given the caller, it first checks
    // their rights over the very roles it takes away, or an admin could strip an owner by a lesser role. The caller is
    // the one the request came from; none means the app's own code. The role is an invitation for a person given it by
    // someone else, and needs no answer from a bot (the team's own), from the person who gives it to themselves, or
    // from no caller. The change is written whole, and refused where it takes the resource's last owner.
    public async Task<TeamUserRole> AddUser(string resourceId, string roleId, string userId,
        ClaimsPrincipal? caller = null, CancellationToken cancellationToken = default)
    {
        var addedUserId = await ChangeTeam(resourceId, roleId, userId, caller, cancellationToken);
        var userRoleList = await GetUserRoles(resourceId: resourceId, roleId: roleId, userId: addedUserId,
            cancellationToken: cancellationToken);
        return userRoleList.Items.Single(x => x.UserId == addedUserId);
    }

    /// <summary>
    /// <see cref="AddUser"/> for a caller that needs no answer: the same change on the same rules, with nothing read back. The
    /// role may be an invitation, takes the place of the user's other roles there unless AllowUserMultiRole, and a role the
    /// user has already is refused (AlreadyExistsException).
    /// </summary>
    public Task GiveUserRole(string resourceId, string roleId, string userId,
        ClaimsPrincipal? caller = null, CancellationToken cancellationToken = default)
    {
        return ChangeTeam(resourceId, roleId, userId, caller, cancellationToken);
    }

    // AddUser's change; answers the user's own id, as the caller may have written it another way
    private async Task<string> ChangeTeam(string resourceId, string roleId, string userId, ClaimsPrincipal? caller,
        CancellationToken cancellationToken)
    {
        var user = await userProvider.Get(userId, cancellationToken);
        if (user.IsBot && !_teamControllersOptions.AllowBotAppOwner && await IsResourceOwnerRole(resourceId, roleId))
            throw new InvalidOperationException("Bot can not be an owner.");

        // the user's own id from here on, as the caller may have written it another way
        userId = user.UserId;

        var userRoles = await roleProvider.GetUserRoles(new UserRoleCriteria
            { ResourceId = resourceId, UserId = userId }, cancellationToken);

        if (userRoles.Any(x => IsSameId(x.Role.RoleId, roleId)))
            throw new AlreadyExistsException("Users");

        // Without MultipleRoles the new role takes the place of every other the user has there, as they are when the
        // change is written; the caller must have the rights over each, which the role provider checks on those very
        // roles.
        var callerUserId = caller != null ? await authorizationProvider.GetUserId(caller, cancellationToken) : null;
        await roleProvider.ChangeUserRoles(new UserRoleChange {
            ResourceId = resourceId,
            UserId = userId,
            RemoveOtherRoles = !_teamControllersOptions.AllowUserMultiRole,
            RemovableRoleIds = caller != null ? await GetWritableRoleIds(caller, resourceId) : null,
            AddRoleId = roleId,
            IsAccepted = user.IsBot || caller == null || IsSameId(callerUserId, userId),
            OwnerRoleIds = await GetOwnerRoleIds(resourceId)
        }, cancellationToken);

        return userId;
    }

    /// <summary>
    /// The person's invitations: roles they were given and haven't accepted, which give nothing until they do.
    /// </summary>
    public async Task<IReadOnlyList<UserRole>> GetInvitations(string userId, CancellationToken cancellationToken)
    {
        var userRoles = await roleProvider.GetUserRoles(new UserRoleCriteria { UserId = userId }, cancellationToken);
        return userRoles.Where(x => x.ConfirmedTime == null).ToArray();
    }

    /// <summary>
    /// The person accepts one of their invitations: that role, on that resource, as it stands. One changed meanwhile (a
    /// Developer's made an owner's) is a role they were not shown, and is not found.
    /// </summary>
    public async Task<UserRole> AcceptInvitation(string resourceId, string roleId, string userId,
        CancellationToken cancellationToken)
    {
        return await roleProvider.AcceptUserRole(resourceId, roleId, userId, cancellationToken)
               ?? throw new NotExistsException("There is no such invitation.");
    }

    /// <summary>
    /// The person declines one of their invitations. Only as it still is: one accepted meanwhile is a role, which
    /// stays.
    /// </summary>
    public async Task DeclineInvitation(string resourceId, string roleId, string userId,
        CancellationToken cancellationToken)
    {
        var removed = await roleProvider.ChangeUserRoles(new UserRoleChange {
            ResourceId = resourceId,
            UserId = userId,
            RemoveRoleIds = [roleId],
            RemovePendingOnly = true,
            OwnerRoleIds = await GetOwnerRoleIds(resourceId)
        }, cancellationToken);

        if (removed.Count == 0)
            throw new NotExistsException("There is no such invitation.");

        await RemoveUnusedAccount(userId);
    }

    /// <summary>
    /// The person leaves the resource's team: every role they have there goes, at once, or none does. The last owner
    /// can't leave (<see cref="UserRoleChange.LastOwnerMessage"/>); the system's roles are its admins' to change.
    /// </summary>
    public async Task LeaveResource(string resourceId, string userId, CancellationToken cancellationToken)
    {
        if (resourceId == GetRootResourceId())
            throw new InvalidOperationException("The system's roles are changed by its admins, not left.");

        var removed = await roleProvider.ChangeUserRoles(new UserRoleChange {
            ResourceId = resourceId,
            UserId = userId,
            RemoveRoleIds = null,
            OwnerRoleIds = await GetOwnerRoleIds(resourceId)
        }, cancellationToken);

        if (removed.Count == 0)
            throw new NotExistsException("You have no role on this resource.");

        await RemoveUnusedAccount(userId);
    }

    public Task<User?> FindUserByEmail(string email, CancellationToken cancellationToken)
    {
        return userProvider.FindByEmail(NormalizeEmail(email), cancellationToken);
    }

    // as sign-up stores it, so an added email answers in one form whether or not an account held it
    private static string NormalizeEmail(string email)
    {
        return email.Trim().ToLowerInvariant();
    }

    public async Task<string> GetUserId(ClaimsPrincipal user, CancellationToken cancellationToken)
    {
        var userId = await authorizationProvider.GetUserId(user,
            cancellationToken) ?? throw new UnregisteredUserException();
        return userId;
    }

    public async Task<User> GetUser(string userId, CancellationToken cancellationToken)
    {
        var user = await userProvider.Get(userId, cancellationToken);

        //AccessedTime should not be set for user due security reason and sharing user account among projects,
        var ret = user.Clone();
        ret.AccessedTime = null;
        return ret;
    }

    public Task<IReadOnlyList<string>> GetUserPermissions(string resourceId, string userId,
        CancellationToken cancellationToken)
    {
        return roleProvider.GetUserPermissions(resourceId: resourceId, userId: userId,
            cancellationToken: cancellationToken);
    }

    public async Task<ListResult<TeamUserRole>> GetUserRoles(
        string? resourceId = null, string? roleId = null, string? userId = null,
        string? search = null, string? firstName = null, string? lastName = null, bool? isBot = null,
        int recordIndex = 0, int? recordCount = null, CancellationToken cancellationToken = default)
    {
        var userRoleList = await roleProvider.GetUserRoles(
            new UserRoleCriteria { ResourceId = resourceId, RoleId = roleId, UserId = userId }, cancellationToken);

        // get users of userRoles; on a resource's team, one who hasn't used it yet shows by email only; users and
        // roles are matched by lookup, not by scans, so a large team costs no more than its size; no role, no user
        var rolesByUser = userRoleList.ToLookup(x => x.UserId);
        var userList = userRoleList.Count == 0
            ? new ListResult<User> { TotalCount = 0, Items = [] }
            : await userProvider.GetUsers(search: search, firstName: firstName, lastName: lastName,
                userIds: userRoleList.Select(x => x.UserId), isBot: isBot, cancellationToken: cancellationToken);

        var users = userList.Items
            .Select(x => new {
                User = x,
                IsHidden = resourceId != null && IsProfileHidden(x, rolesByUser[x.UserId])
            })
            .Where(x => !x.IsHidden || MatchesHiddenProfile(x.User, search, firstName, lastName))
            .Select(x => x.IsHidden ? HideProfile(x.User) : HideInternalFields(x.User))
            .ToDictionary(x => x.UserId);

        var userRoles = userRoleList
            .Select(x => new TeamUserRole {
                ResourceId = x.ResourceId,
                Role = x.Role,
                UserId = x.UserId,
                ConfirmedTime = x.ConfirmedTime,
                User = users.GetValueOrDefault(x.UserId)
            })
            .OrderBy(x => x.User?.FirstName)
            .ToArray();

        // a user filter drops the roles whose user it left out
        if (search != null || firstName != null || lastName != null || isBot != null)
            userRoles = userRoles.Where(x => x.User != null).ToArray();

        var ret = new ListResult<TeamUserRole> {
            Items = userRoles.Skip(recordIndex).Take(recordCount ?? int.MaxValue).ToArray(),
            TotalCount = userRoles.Length
        };

        return ret;
    }

    public async Task<TeamUser> GetUser(string resourceId, string userId, CancellationToken cancellationToken)
    {
        var user = await userProvider.FindById(userId, cancellationToken);
        return await GetTeamUser(resourceId, user, cancellationToken);
    }

    public async Task<TeamUser> GetUserByEmail(string resourceId, string email, CancellationToken cancellationToken)
    {
        var user = await userProvider.FindByEmail(NormalizeEmail(email), cancellationToken);
        return await GetTeamUser(resourceId, user, cancellationToken);
    }

    // a resource's readers find only its own team, not even learning whether anyone else exists;
    // the root resource's readers already read every team, so they find any user
    private async Task<TeamUser> GetTeamUser(string resourceId, User? user, CancellationToken cancellationToken)
    {
        var userRoles = user != null
            ? await roleProvider.GetUserRoles(new UserRoleCriteria { ResourceId = resourceId, UserId = user.UserId },
                cancellationToken)
            : [];

        if (user == null || (userRoles.Count == 0 && resourceId != GetRootResourceId()))
            throw new NotExistsException("There is no such user in this resource.");

        return new TeamUser {
            User = IsProfileHidden(user, userRoles) ? HideProfile(user) : HideInternalFields(user),
            Roles = userRoles.Select(x => x.Role).ToArray()
        };
    }

    /// <summary>
    /// Takes a role away, refused where it is the resource's last owner's
    /// (<see cref="UserRoleChange.LastOwnerMessage"/>).
    /// </summary>
    public async Task RemoveUser(string resourceId, string roleId, string userId, CancellationToken cancellationToken)
    {
        await roleProvider.ChangeUserRoles(new UserRoleChange {
            ResourceId = resourceId,
            UserId = userId,
            RemoveRoleIds = [roleId],
            OwnerRoleIds = await GetOwnerRoleIds(resourceId)
        }, cancellationToken);

        await RemoveUnusedAccount(userId);
    }

    // With its user's last role goes a bot, or an account an email add made and no one has used; a person who has
    // signed in keeps theirs, as leaving one team must not delete them. The role is gone already: the clean-up has a
    // deadline of its own, whatever the caller does meanwhile.
    private async Task RemoveUnusedAccount(string userId)
    {
        using var finish = new CancellationTokenSource(FinishTimeout);
        var userRoles = await roleProvider.GetUserRoles(new UserRoleCriteria { UserId = userId }, finish.Token);
        if (userRoles.Count > 0)
            return;

        // read, then deleted, left so: a first sign-in, or another team's add, at that very moment can still lose
        // the account, costing a new sign-up, or a new add; a role that add gave goes with it below
        var user = await userProvider.Get(userId, finish.Token);
        if (!user.IsBot && (user.AccessedTime != null || user.IsEmailVerified))
            return;

        await userProvider.Remove(userId, finish.Token);
        await RemoveRolesOfDeletedUser(userId, finish.Token);
    }

    // A role given to the user while their account was being deleted (the add read the account just before) is taken
    // too, so no role of a deleted account is left to count as an owner; one given after this, by an add that read the
    // account before it went, is the window left, a moment wide.
    private Task RemoveRolesOfDeletedUser(string userId, CancellationToken cancellationToken)
    {
        return roleProvider.RemoveUserRoles(new UserRoleCriteria { UserId = userId }, cancellationToken);
    }

    // the roles the caller may give or take on the resource: those with RoleWrite there, and an owner's only with
    // RoleWriteOwner too
    private async Task<IReadOnlySet<string>> GetWritableRoleIds(ClaimsPrincipal caller, string resourceId)
    {
        var roleIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        if (!await CheckUserPermission(caller, resourceId, RolePermissions.RoleWrite))
            return roleIds;

        var mayWriteOwners = await CheckUserPermission(caller, resourceId, RolePermissions.RoleWriteOwner);
        foreach (var role in await roleProvider.GetRoles(resourceId))
            if (mayWriteOwners || !await IsResourceOwnerRole(resourceId, role.RoleId))
                roleIds.Add(role.RoleId);

        return roleIds;
    }

    /// <summary>
    /// Deletes the account with its roles, where its roles stayed behind before; refused, and nothing removed, when the
    /// user is a resource's last owner (<see cref="UserRoleChange.LastOwnerMessage"/>).
    /// </summary>
    public async Task DeleteUser(string userId, CancellationToken cancellationToken)
    {
        await roleProvider.RemoveAllUserRoles(userId, await GetOwnerRoleIds(resourceId: null), cancellationToken);

        using var finish = new CancellationTokenSource(FinishTimeout);
        await userProvider.Remove(userId, finish.Token);
        await RemoveRolesOfDeletedUser(userId, finish.Token);
    }

    public async Task<IEnumerable<Role>> GetRoles(string resourceId)
    {
        var roles = await roleProvider.GetRoles(resourceId);
        return roles;
    }

    public async Task<ApiKey> CreateSystemApiKey(string secret, CancellationToken cancellationToken)
    {
        // checked before the secret, so a server where it is off never even compares it
        if (!_authenticationOptions.IsSystemApiKeyAllowed(hostEnvironment.IsDevelopment()))
            throw new UnauthorizedAccessException("The system api key is disabled.");

        if (!_authenticationOptions.MatchesSecret(secret))
            throw new UnauthorizedAccessException("Bad secret.");

        var rootResourceId = GetRootResourceId();
        var systemRoles = await roleProvider.GetRoles(rootResourceId);
        if (!systemRoles.Any())
            throw new NotExistsException("Could not find any system roles.");

        foreach (var systemRole in systemRoles) {
            var permissions =
                await roleProvider.GetRolePermissions(resourceId: rootResourceId, roleId: systemRole.RoleId);

            if (permissions.Contains(RolePermissions.RoleWrite)) {
                var apiKey = await AddNewBot(rootResourceId, systemRole.RoleId,
                    new TeamAddBotParam { Name = $"TestAdmin_{Guid.NewGuid()}" }, cancellationToken);

                return apiKey;
            }
        }

        throw new NotExistsException($"Could not find {nameof(RolePermissions.RoleWrite)} in any system roles.");
    }

    public async Task<bool> CheckUserPermission(ClaimsPrincipal caller, string resourceId, string permission)
    {
        if (caller.Identity?.IsAuthenticated == false)
            return false;

        var ret = await authorizationService.AuthorizeAsync(caller, resourceId,
            new PermissionAuthorizationRequirement { Permission = permission });

        return ret.Succeeded;
    }

    public async Task VerifyRoleReadPermission(ClaimsPrincipal caller, string resourceId)
    {
        if (!await CheckUserPermission(caller, resourceId, RolePermissions.RoleRead))
            throw new UnauthorizedAccessException();
    }

    public async Task<IReadOnlyList<TeamUserRole>> VerifyWritePermissionOnUser(ClaimsPrincipal caller,
        string resourceId, string userId, CancellationToken cancellationToken)
    {
        // check user permission over all the user roles on this resource
        var userRoles = await GetUserRoles(resourceId: resourceId, userId: userId,
            cancellationToken: cancellationToken);
        if (!userRoles.Items.Any())
            throw new UnauthorizedAccessException();

        foreach (var userRole in userRoles.Items)
            await VerifyWritePermissionOnRole(caller, resourceId, userRole.Role.RoleId);

        return [.. userRoles.Items];
    }

    public async Task VerifyWritePermissionOnRole(ClaimsPrincipal caller, string resourceId, string roleId)
    {
        if (!await CheckUserPermission(caller, resourceId, RolePermissions.RoleWrite))
            throw new UnauthorizedAccessException();

        // an owner's role takes the right to change the owners too
        if (await IsResourceOwnerRole(resourceId, roleId) &&
            !await CheckUserPermission(caller, resourceId, RolePermissions.RoleWriteOwner))
            throw new UnauthorizedAccessException();
    }


    // how long an account's clean-up may take once its last role is gone: past the caller's own token, so a caller who
    // goes away leaves no half-made clean-up behind
    private static readonly TimeSpan FinishTimeout = TimeSpan.FromSeconds(30);

    // The roles that make an owner (those with RoleWriteOwner), which the role provider keeps on every team. The root
    // has none ("the system resource has no owner"), so its roles keep no such rule; any other resource holds the same
    // roles, so with no resource given (a user's every role) any id but the root's names them.
    private async Task<IReadOnlySet<string>> GetOwnerRoleIds(string? resourceId)
    {
        var ownerRoleIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        if (resourceId == GetRootResourceId())
            return ownerRoleIds;

        resourceId ??= AnyResourceId;
        foreach (var role in await roleProvider.GetRoles(resourceId))
            if ((await roleProvider.GetRolePermissions(resourceId, role.RoleId))
                .Contains(RolePermissions.RoleWriteOwner))
                ownerRoleIds.Add(role.RoleId);

        return ownerRoleIds;
    }

    private const string AnyResourceId = "any";

    public string GetRootResourceId()
    {
        return AuthorizationConstants.RootResourceId;
    }

    // a Guid id may be written several ways (upper case, no hyphens); any other id compares as written
    private static bool IsSameId(string? id1, string id2)
    {
        return Guid.TryParse(id1, out var guid1) && Guid.TryParse(id2, out var guid2)
            ? guid1 == guid2
            : id1 == id2;
    }
}