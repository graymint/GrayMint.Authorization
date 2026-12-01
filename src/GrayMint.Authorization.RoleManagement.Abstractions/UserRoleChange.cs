namespace GrayMint.Authorization.RoleManagement.Abstractions;

/// <summary>
/// One change of a user's roles on one resource, which the role provider writes whole or not at all: the roles to take
/// away go, then the role to give is given. With <see cref="OwnerRoleIds"/> it is refused when it would leave the
/// resource without an accepted owner, on it or on a resource above it below the root.
/// </summary>
public class UserRoleChange
{
    public const string LastOwnerMessage =
        "The resource's last owner can't leave or be removed: make someone else an owner first, " +
        "or delete the resource.";

    public required string ResourceId { get; init; }
    public required string UserId { get; init; }

    /// <summary>The roles to take away; null takes every role the user has on the resource.</summary>
    public IReadOnlyCollection<string>? RemoveRoleIds { get; init; } = [];

    /// <summary>Takes away invitations only: a role the user has accepted stays.</summary>
    public bool RemovePendingOnly { get; init; }

    /// <summary>
    /// Takes away every role the user has on the resource but the one given, as they are when the change is written:
    /// the one-role-per-member replacement, which a list read before would get wrong when another change came first.
    /// </summary>
    public bool RemoveOtherRoles { get; init; }

    /// <summary>
    /// The roles the caller may take away; the change is refused (UnauthorizedAccessException) when it would take
    /// another. Null for the app's own code, which may take any.
    /// </summary>
    public IReadOnlySet<string>? RemovableRoleIds { get; init; }

    /// <summary>The role to give, once the others are taken away.</summary>
    public string? AddRoleId { get; init; }

    /// <summary>
    /// The given role needs no answer: a bot's, the person's own, the app's own code's. Otherwise it is an invitation,
    /// unless the user accepted a role on the resource, or on one above it below the root.
    /// </summary>
    public bool IsAccepted { get; init; }

    /// <summary>The roles that make an owner; null applies no owner rule.</summary>
    public IReadOnlySet<string>? OwnerRoleIds { get; init; }
}
