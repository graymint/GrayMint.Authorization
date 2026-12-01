namespace GrayMint.Authorization.RoleManagement.Abstractions;

/// <summary>
/// A user's role on a resource.
/// </summary>
public class UserRole
{
    /// <summary>
    /// The resource's id.
    /// </summary>
    public required string ResourceId { get; init; }
    /// <summary>
    /// The user's id.
    /// </summary>
    public required string UserId { get; init; }
    /// <summary>
    /// The role.
    /// </summary>
    public required Role Role { get; init; }

    /// <summary>
    /// When the member accepted the role, in UTC. Null while it is an invitation: until it is accepted it gives no
    /// permission, and the team sees only the member's email.
    /// </summary>
    public required DateTime? ConfirmedTime { get; init; }
}