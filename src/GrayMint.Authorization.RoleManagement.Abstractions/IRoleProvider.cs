using GrayMint.Common.Generics;

namespace GrayMint.Authorization.RoleManagement.Abstractions;

public interface IRoleProvider : IRoleAuthorizationProvider
{
    Task<IReadOnlyList<Role>> GetRoles(string resourceId);
    Task<Role> GetRole(string resourceId, string roleId);
    Task<Role?> FindRoleByName(string resourceId, string roleName);
    Task<IReadOnlyList<string>> GetRolePermissions(string resourceId, string roleId);
    // A role given to a person is an invitation, which gives no permission until they accept it (AcceptUserRole),
    // unless isAccepted says it needs no one's agreement (a bot's, the person's own, the app's own code's); it is
    // accepted at once too for a person who accepted a role on the resource or on one above it, below the root.
    Task<UserRole> AddUserRole(string resourceId, string roleId, string userId, bool isAccepted,
        CancellationToken cancellationToken);

    // the user's invitation to the role on the resource, accepted; null when there is no such invitation
    Task<UserRole?> AcceptUserRole(string resourceId, string roleId, string userId,
        CancellationToken cancellationToken);

    // A team change, read and written in one serializable transaction, so two at once never both take the last owner;
    // answers the roles it took away.
    Task<IReadOnlyList<UserRole>> ChangeUserRoles(UserRoleChange change, CancellationToken cancellationToken);

    // Every role of the user, in one transaction; refused when the user is a resource's last accepted owner
    // (ownerRoleIds: the roles that make an owner). Answers the roles it took away.
    Task<IReadOnlyList<UserRole>> RemoveAllUserRoles(string userId, IReadOnlySet<string> ownerRoleIds,
        CancellationToken cancellationToken);

    Task RemoveUserRoles(UserRoleCriteria criteria, CancellationToken cancellationToken);
    Task<ListResult<UserRole>> GetUserRoles(UserRoleCriteria criteria, int recordIndex, int recordCount,
        CancellationToken cancellationToken);
}