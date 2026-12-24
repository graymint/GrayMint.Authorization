using System.Data;
using System.Data.Common;
using GrayMint.Authorization.Abstractions;
using GrayMint.Authorization.RoleManagement.Abstractions;
using GrayMint.Authorization.RoleManagement.RoleProviders.DtoConverters;
using GrayMint.Authorization.RoleManagement.RoleProviders.Dtos;
using GrayMint.Authorization.RoleManagement.RoleProviders.Models;
using GrayMint.Authorization.RoleManagement.RoleProviders.Persistence;
using GrayMint.Common.Generics;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Storage;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.Options;

namespace GrayMint.Authorization.RoleManagement.RoleProviders;

public class RoleProvider : IRoleProvider
{
    private readonly RoleDbContext _roleDbContext;
    private readonly RoleProviderOptions _roleProviderOptions;
    private readonly IRoleResourceProvider _roleResourceProvider;
    private readonly IEnumerable<GmRole> _roles;
    private readonly UserAuthorizationCache _userAuthorizationCache;
    public string RootResourceId { get; }

    public RoleProvider(
        RoleDbContext roleDbContext,
        UserAuthorizationCache userAuthorizationCache,
        IRoleResourceProvider roleResourceProvider,
        IOptions<RoleProviderOptions> roleProviderOptions)
    {
        if (roleProviderOptions.Value.Roles.GroupBy(x => x.RoleId).Any(g => g.Count() > 1))
            throw new DuplicateNameException("Duplicate RoleId has been found.");

        _roleDbContext = roleDbContext;
        _roleProviderOptions = roleProviderOptions.Value;
        _userAuthorizationCache = userAuthorizationCache;
        _roleResourceProvider = roleResourceProvider;
        _roles = roleProviderOptions.Value.Roles;
        RootResourceId = AuthorizationConstants.RootResourceId;
    }

    public async Task<UserRole> AddUserRole(string resourceId, string roleId, string userId, bool isAccepted,
        CancellationToken cancellationToken)
    {
        // a system role is for the system resource alone, and a resource's role there would apply to every resource
        var role = _roles.Single(x => x.RoleId == roleId);
        if (role.IsRoot != IsRootResource(resourceId))
            throw new InvalidOperationException(role.IsRoot
                ? $"The role of {role.RoleName} can only be added on the system resource."
                : $"The role of {role.RoleName} can not be added on the system resource.");

        // A member who accepted a role on the resource, or on one above it, has agreed to this team already: a new role
        // there (a promotion), or on a resource under it, asks them nothing new. Read from the database, not the cache:
        // a membership another process ended may still be cached here, and must not accept a new role.
        var userGuid = Guid.Parse(userId);
        _roleDbContext.ChangeTracker.Clear();
        var userRoleModels = await _roleDbContext.UserRoles
            .AsNoTracking()
            .Where(x => x.UserId == userGuid)
            .ToArrayAsync(cancellationToken);

        var confirmedTime = isAccepted
            ? DateTime.UtcNow
            : await FindAcceptedTime(resourceId, userRoleModels, cancellationToken);

        var entry = await _roleDbContext.UserRoles
            .AddAsync(new UserRoleModel {
                RoleId = Guid.Parse(roleId),
                UserId = userGuid,
                ResourceId = resourceId,
                ConfirmedTime = confirmedTime
            }, cancellationToken);

        await _roleDbContext.SaveChangesAsync(cancellationToken);
        _userAuthorizationCache.ClearUserItems(userId);
        return entry.Entity.ToDto(_roles);
    }

    public Task<IReadOnlyList<UserRole>> ChangeUserRoles(UserRoleChange change, CancellationToken cancellationToken)
    {
        return RetryOnConflict(() => ChangeUserRolesOnce(change, cancellationToken));
    }

    public Task<IReadOnlyList<UserRole>> RemoveAllUserRoles(string userId, IReadOnlySet<string> ownerRoleIds,
        CancellationToken cancellationToken)
    {
        return RetryOnConflict(() => RemoveAllUserRolesOnce(userId, ownerRoleIds, cancellationToken));
    }

    private async Task<IReadOnlyList<UserRole>> ChangeUserRolesOnce(UserRoleChange change,
        CancellationToken cancellationToken)
    {
        var userGuid = Guid.Parse(change.UserId);
        Guid? addRoleGuid = null;
        if (change.AddRoleId != null) {
            var role = _roles.Single(x => x.RoleId == change.AddRoleId);
            if (role.IsRoot != IsRootResource(change.ResourceId))
                throw new InvalidOperationException(role.IsRoot
                    ? $"The role of {role.RoleName} can only be added on the system resource."
                    : $"The role of {role.RoleName} can not be added on the system resource.");

            addRoleGuid = Guid.Parse(role.RoleId);
        }

        // the resources above it are read first, from the resource provider: the tree is no part of the race
        var ancestorIds = await GetAncestorIds(change.ResourceId, cancellationToken);
        var ownerGuids = ToGuids(change.OwnerRoleIds);
        var removeGuids = change.RemoveRoleIds == null ? null : ToGuids(change.RemoveRoleIds);

        _roleDbContext.ChangeTracker.Clear();
        await using var transaction = await BeginSerializableTransaction(cancellationToken);

        // the user's roles here and above, and the owners' here and above: all the change decides on
        var resourceIds = ancestorIds.Prepend(change.ResourceId).ToArray();
        var rows = await _roleDbContext.UserRoles
            .Where(x => Enumerable.Contains(resourceIds, x.ResourceId) &&
                        (x.UserId == userGuid || Enumerable.Contains(ownerGuids, x.RoleId)))
            .ToArrayAsync(cancellationToken);

        var userRows = rows
            .Where(x => x.UserId == userGuid && IsSameResource(x.ResourceId, change.ResourceId))
            .ToArray();
        var removed = userRows
            .Where(x => change.RemoveOtherRoles
                ? x.RoleId != addRoleGuid
                : (removeGuids == null || removeGuids.Contains(x.RoleId)) &&
                  (!change.RemovePendingOnly || x.ConfirmedTime == null))
            .ToArray();

        // the caller's rights over the roles actually taken away, as they are now, not as a read before saw them
        if (change.RemovableRoleIds != null) {
            var removableGuids = ToGuids(change.RemovableRoleIds);
            if (removed.Any(x => !removableGuids.Contains(x.RoleId)))
                throw new UnauthorizedAccessException();
        }

        // the role given: accepted as asked, or for a member who accepted a role here (one taken away now too: a
        // promotion) or above it, below the root
        UserRoleModel? added = null;
        if (addRoleGuid != null && userRows.All(x => x.RoleId != addRoleGuid || removed.Contains(x))) {
            var acceptedTime = change.IsAccepted
                ? DateTime.UtcNow
                : rows.Where(x => x.UserId == userGuid && x.ConfirmedTime != null).Max(x => x.ConfirmedTime);

            added = new UserRoleModel {
                ResourceId = change.ResourceId,
                UserId = userGuid,
                RoleId = addRoleGuid.Value,
                ConfirmedTime = acceptedTime
            };
        }

        // the owner rule, on the team as it would be after the change
        if (change.OwnerRoleIds != null && removed.Any(x => IsAcceptedOwner(x, ownerGuids))) {
            var stays = rows.Except(removed).Any(x => IsAcceptedOwner(x, ownerGuids)) ||
                        (added != null && IsAcceptedOwner(added, ownerGuids));
            if (!stays)
                throw new InvalidOperationException(UserRoleChange.LastOwnerMessage);
        }

        _roleDbContext.UserRoles.RemoveRange(removed);
        if (added != null)
            await _roleDbContext.UserRoles.AddAsync(added, cancellationToken);

        await SaveChangeAsync(cancellationToken);
        if (transaction != null)
            await transaction.CommitAsync(cancellationToken);

        _userAuthorizationCache.ClearUserItems(change.UserId);
        return removed.Select(x => x.ToDto(_roles)).ToArray();
    }

    private async Task<IReadOnlyList<UserRole>> RemoveAllUserRolesOnce(string userId, IReadOnlySet<string> ownerRoleIds,
        CancellationToken cancellationToken)
    {
        var userGuid = Guid.Parse(userId);
        var ownerGuids = ToGuids(ownerRoleIds);
        _roleDbContext.ChangeTracker.Clear();
        await using var transaction = await BeginSerializableTransaction(cancellationToken);

        var userRows = await _roleDbContext.UserRoles
            .Where(x => x.UserId == userGuid)
            .ToArrayAsync(cancellationToken);

        // each resource the user is an accepted owner of keeps another one, on it or above it
        foreach (var ownedResourceId in userRows.Where(x => IsAcceptedOwner(x, ownerGuids)).Select(x => x.ResourceId)
                     .Distinct(StringComparer.OrdinalIgnoreCase)) {
            var resourceIds = (await GetAncestorIds(ownedResourceId, cancellationToken))
                .Prepend(ownedResourceId)
                .ToArray();
            var hasOtherOwner = await _roleDbContext.UserRoles
                .AnyAsync(x => Enumerable.Contains(resourceIds, x.ResourceId) && x.UserId != userGuid &&
                               x.ConfirmedTime != null && Enumerable.Contains(ownerGuids, x.RoleId), cancellationToken);

            if (!hasOtherOwner)
                throw new InvalidOperationException(UserRoleChange.LastOwnerMessage);
        }

        _roleDbContext.UserRoles.RemoveRange(userRows);
        await SaveChangeAsync(cancellationToken);
        if (transaction != null)
            await transaction.CommitAsync(cancellationToken);

        _userAuthorizationCache.ClearUserItems(userId);
        return userRows.Select(x => x.ToDto(_roles)).ToArray();
    }

    // A change's transaction fails whole, and RetryOnConflict decides it again in a new one, so its save keeps no savepoint
    // to fall back to, whose release costs PostgreSQL a round trip.
    private async Task SaveChangeAsync(CancellationToken cancellationToken)
    {
        var autoSavepoints = _roleDbContext.Database.AutoSavepointsEnabled;
        _roleDbContext.Database.AutoSavepointsEnabled = false;
        try {
            await _roleDbContext.SaveChangesAsync(cancellationToken);
        }
        finally {
            _roleDbContext.Database.AutoSavepointsEnabled = autoSavepoints;
        }
    }

    // Serializable, so two changes that each read "another owner stays" and each take one can't both commit: the
    // database fails one, and RetryOnConflict decides it again on what the other left. A store with no transactions
    // (in-memory tests) runs the change as it is. Never inside another transaction: its isolation, its retry and its
    // commit would not be this change's.
    private async Task<IDbContextTransaction?> BeginSerializableTransaction(CancellationToken cancellationToken)
    {
        if (!_roleDbContext.Database.IsRelational())
            return null;

        if (_roleDbContext.Database.CurrentTransaction != null)
            throw new InvalidOperationException("A team change runs in a transaction of its own, not inside another.");

        return await _roleDbContext.Database.BeginTransactionAsync(IsolationLevel.Serializable, cancellationToken);
    }

    private static async Task<IReadOnlyList<UserRole>> RetryOnConflict(Func<Task<IReadOnlyList<UserRole>>> change)
    {
        for (var attempt = 1; ; attempt++) {
            try {
                return await change();
            }
            catch (Exception ex) when (attempt < 3 && IsConflict(ex)) {
                // another change of the same team at the same moment: read again, and decide again
            }
        }
    }

    // a serialization failure (PostgreSQL's 40001) or a deadlock (SQL Server's 1205), however the provider wraps it
    private static bool IsConflict(Exception ex)
    {
        for (var inner = ex; inner != null; inner = inner.InnerException)
            if (inner is DbException dbException &&
                (dbException.SqlState == "40001" || dbException.IsTransient ||
                 dbException.Message.Contains("deadlock", StringComparison.OrdinalIgnoreCase)))
                return true;

        return false;
    }

    private async Task<IReadOnlyList<string>> GetAncestorIds(string resourceId, CancellationToken cancellationToken)
    {
        var ancestorIds = new List<string>();
        var visited = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { resourceId };
        for (var id = await _roleResourceProvider.GetParentResourceId(resourceId, cancellationToken);
             id != null && !IsRootResource(id) && visited.Add(id);
             id = await _roleResourceProvider.GetParentResourceId(id, cancellationToken))
            ancestorIds.Add(id);

        return ancestorIds;
    }

    private static bool IsAcceptedOwner(UserRoleModel userRole, IReadOnlySet<Guid> ownerGuids)
    {
        return userRole.ConfirmedTime != null && ownerGuids.Contains(userRole.RoleId);
    }

    private static bool IsSameResource(string resourceId1, string resourceId2)
    {
        return resourceId1.Equals(resourceId2, StringComparison.OrdinalIgnoreCase);
    }

    // a role id however it is written (case, hyphens): the rule never misses an owner's role written another way
    private static IReadOnlySet<Guid> ToGuids(IEnumerable<string>? roleIds)
    {
        return roleIds?.Select(Guid.Parse).ToHashSet() ?? [];
    }

    public async Task RemoveUserRoles(UserRoleCriteria criteria, CancellationToken cancellationToken)
    {
        // no criterion at all would match every role of every user
        if (criteria is { RoleId: null, UserId: null, ResourceId: null })
            throw new ArgumentException("Removing user roles needs at least one criterion.", nameof(criteria));

        _roleDbContext.ChangeTracker.Clear();
        var userRoles = await _roleDbContext.UserRoles
            .Where(x =>
                (criteria.RoleId == null || x.RoleId == Guid.Parse(criteria.RoleId)) &&
                (criteria.UserId == null || x.UserId == Guid.Parse(criteria.UserId)) &&
                (criteria.ResourceId == null || x.ResourceId == criteria.ResourceId))
            .ToArrayAsync(cancellationToken);

        _roleDbContext.UserRoles.RemoveRange(userRoles);
        await _roleDbContext.SaveChangesAsync(cancellationToken);

        foreach (var userRole in userRoles)
            _userAuthorizationCache.ClearUserItems(userRole.UserId.ToString());
    }

    public Task<IReadOnlyList<Role>> GetRoles(string resourceId)
    {
        var isRoot = IsRootResource(resourceId);
        IReadOnlyList<Role> roles = _roles.Where(x => x.IsRoot == isRoot)
            .Select(Role (x) => x)
            .ToArray();

        return Task.FromResult(roles);
    }

    public Task<Role> GetRole(string resourceId, string roleId)
    {
        var isRoot = IsRootResource(resourceId);
        var role = _roles.Single(x => x.RoleId == roleId && x.IsRoot == isRoot);
        return Task.FromResult<Role>(role);
    }

    public Task<Role?> FindRoleByName(string resourceId, string roleName)
    {
        var isRoot = IsRootResource(resourceId);
        var role = _roles.SingleOrDefault(x => x.RoleName == roleName && x.IsRoot == isRoot);
        return Task.FromResult<Role?>(role);
    }

    public async Task<IReadOnlyList<UserRole>> GetUserRoles(UserRoleCriteria criteria,
        CancellationToken cancellationToken)
    {
        var res = await GetUserRoles(criteria, 0, int.MaxValue, cancellationToken);
        return [.. res.Items];
    }

    public async Task<ListResult<UserRole>> GetUserRoles(UserRoleCriteria criteria, int recordIndex, int recordCount,
        CancellationToken cancellationToken)
    {
        if (criteria.UserId != null)
            return await GetUserRolesWithUserFilter(criteria.ResourceId, criteria.UserId, criteria.RoleId,
                recordIndex: recordIndex, recordCount: recordCount, cancellationToken: cancellationToken);

        // a role id that is no Guid matches no one
        Guid? roleGuid = Guid.TryParse(criteria.RoleId, out var parsedRoleId) ? parsedRoleId : null;
        if (criteria.RoleId != null && roleGuid == null)
            return new ListResult<UserRole> { TotalCount = 0, Items = [] };

        await using var trans = await _roleDbContext.WithNoLockTransactionForRead(cancellationToken);
        var query = _roleDbContext.UserRoles
            .Where(x =>
                (roleGuid == null || x.RoleId == roleGuid) &&
                (criteria.ResourceId == null || x.ResourceId == criteria.ResourceId));

        var results = await query
            .OrderBy(x => x.ResourceId)
            .Skip(recordIndex)
            .Take(recordCount)
            .ToArrayAsync(cancellationToken);

        var ret = new ListResult<UserRole> {
            TotalCount = results.Length < recordCount
                ? recordIndex + results.Length
                : await query.CountAsync(cancellationToken),
            Items = results.Select(x => x.ToDto(_roles)).ToArray()
        };

        return ret;
    }

    private async Task<ListResult<UserRole>> GetUserRolesWithUserFilter(string? resourceId, string userId,
        string? roleId, int recordIndex, int recordCount, CancellationToken cancellationToken)
    {
        // an id that is no Guid belongs to no one, so it answers as an unknown user does
        if (!Guid.TryParse(userId, out var userGuid))
            return new ListResult<UserRole> { TotalCount = 0, Items = [] };

        var userRoleModels = await GetUserRoleModels(userGuid, userId, cancellationToken);
        var userRoles = userRoleModels
            .Where(x =>
                (roleId == null || (Guid.TryParse(roleId, out var roleGuid) && x.RoleId == roleGuid)) &&
                (resourceId == null || x.ResourceId.Equals(resourceId, StringComparison.OrdinalIgnoreCase)))
            .OrderBy(x => x.ResourceId)
            .ToArray();

        var ret = new ListResult<UserRole> {
            TotalCount = userRoles.Length,
            Items = userRoles.Skip(recordIndex).Take(recordCount).Select(x => x.ToDto(_roles)).ToArray()
        };

        return ret;
    }

    // all of a user's roles, cached as they are read; none is kept only for a user the cache already holds, such
    // as the request's own, so a user without roles costs no read per request while ids of no one leave nothing
    private Task<IReadOnlyList<UserRoleModel>> GetUserRoleModels(Guid userGuid, string userId,
        CancellationToken cancellationToken)
    {
        return _userAuthorizationCache.GetOrCreateRequiredUserItemAsync<IReadOnlyList<UserRoleModel>>(userId,
            "user-roles", async entry => {
                await using var trans = await _roleDbContext.WithNoLockTransactionForRead(cancellationToken);

                // Untracked: a context that tracks the rows from an earlier read of its request answers with them as they were
                // then, and every request would be given that from the cache.
                var res = await _roleDbContext.UserRoles
                    .AsNoTracking()
                    .Where(x => x.UserId == userGuid)
                    .ToArrayAsync(cancellationToken);

                entry.SetAbsoluteExpiration(_roleProviderOptions.CacheTimeout);
                if (res.Length == 0)
                    UserAuthorizationCache.RefuseEntryForUncachedUser(entry);

                return res;
            });
    }

    public async Task<UserRole?> AcceptUserRole(string resourceId, string roleId, string userId,
        CancellationToken cancellationToken)
    {
        // an id that is no Guid belongs to no one, so it has no invitation
        if (!Guid.TryParse(userId, out var userGuid) || !Guid.TryParse(roleId, out var roleGuid))
            return null;

        // read from the database, not the cache: the invitation may have changed in another process meanwhile, and
        // the update below takes it only as it still is
        _roleDbContext.ChangeTracker.Clear();
        var userRoleModel = await _roleDbContext.UserRoles
            .SingleOrDefaultAsync(x => x.UserId == userGuid && x.RoleId == roleGuid && x.ResourceId == resourceId &&
                                       x.ConfirmedTime == null, cancellationToken);

        // The caller may ask by roles that this process remembers from before another request, or another process, accepted
        // it: what is remembered goes, or the role would give nothing here until it runs out.
        if (userRoleModel == null) {
            _userAuthorizationCache.ClearUserItems(userId);
            return null;
        }

        var confirmedTime = DateTime.UtcNow;
        var updated = await _roleDbContext.UserRoles
            .Where(x => x.UserRoleId == userRoleModel.UserRoleId && x.ConfirmedTime == null)
            .ExecuteUpdateAsync(setters => setters.SetProperty(x => x.ConfirmedTime, confirmedTime), cancellationToken);

        // the user's cached roles and permissions were read while it gave nothing
        _userAuthorizationCache.ClearUserItems(userId);
        if (updated == 0)
            return null;

        userRoleModel.ConfirmedTime = confirmedTime;
        return userRoleModel.ToDto(_roles);
    }

    // The time the user accepted a role on the resource, or on the nearest one above it that they accepted one on; the
    // root is no team, so a system role counts for nothing here. Null when they accepted none: the new role waits for
    // them.
    private async Task<DateTime?> FindAcceptedTime(string resourceId, IReadOnlyList<UserRoleModel> userRoleModels,
        CancellationToken cancellationToken)
    {
        var visited = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        for (var id = resourceId; id != null && !IsRootResource(id) && visited.Add(id);
             id = await _roleResourceProvider.GetParentResourceId(id, cancellationToken)) {
            var acceptedTime = userRoleModels
                .Where(x => x.ResourceId.Equals(id, StringComparison.OrdinalIgnoreCase))
                .Max(x => x.ConfirmedTime);

            if (acceptedTime != null)
                return acceptedTime;
        }

        return null;
    }

    public async Task<IReadOnlyList<string>> GetUserPermissions(string resourceId, string userId,
        CancellationToken cancellationToken)
    {
        var permissions = await _userAuthorizationCache.GetOrCreateRequiredUserItemAsync(userId,
            $"resources:{resourceId}:user-permissions", async entry => {
                entry.SetAbsoluteExpiration(_roleProviderOptions.CacheTimeout);
                var res = await GetUserPermissionsInternal(resourceId, userId, cancellationToken);

                // an empty set isn't kept, so made-up resource ids can't grow the cache
                if (res.Count == 0)
                    UserAuthorizationCache.RefuseEntry(entry);

                return res;
            });

        return permissions;
    }

    private async Task<IReadOnlyList<string>> GetUserPermissionsInternal(string resourceId, string userId,
        CancellationToken cancellationToken)
    {
        var userRoles = await GetUserRoles(new UserRoleCriteria { ResourceId = resourceId, UserId = userId },
            cancellationToken);

        // an invitation gives nothing until the person accepts it
        var roles = _roles.Where(x => userRoles.Any(y => y.Role.RoleId == x.RoleId && y.ConfirmedTime != null))
            .DistinctBy(x => x.RoleId);

        var permissions = roles.SelectMany(x => x.Permissions).ToList();

        var parentResourceId = await _roleResourceProvider.GetParentResourceId(resourceId,
            cancellationToken) ?? RootResourceId;
        if (!IsRootResource(resourceId))
            permissions.AddRange(await GetUserPermissions(parentResourceId, userId, cancellationToken));

        return permissions.Distinct().ToArray();
    }

    public Task<IReadOnlyList<string>> GetRolePermissions(string resourceId, string roleId)
    {
        var permissions = _roles.Single(x => x.RoleId == roleId).Permissions;
        return Task.FromResult(permissions);
    }

    private bool IsRootResource(string resourceId)
    {
        return resourceId == RootResourceId;
    }
}