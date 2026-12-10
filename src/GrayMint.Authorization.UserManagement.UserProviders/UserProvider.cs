using GrayMint.Authorization.Abstractions;
using GrayMint.Authorization.UserManagement.Abstractions;
using GrayMint.Authorization.UserManagement.UserProviders.DtoConverters;
using GrayMint.Authorization.UserManagement.UserProviders.Models;
using GrayMint.Authorization.UserManagement.UserProviders.Persistence;
using GrayMint.Common.Exceptions;
using GrayMint.Common.Generics;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.Options;

namespace GrayMint.Authorization.UserManagement.UserProviders;

public class UserProvider(
    UserDbContext userDbContext,
    UserAuthorizationCache userAuthorizationCache,
    IOptions<UserProviderOptions> userProviderOptions,
    IMemoryCache memoryCache)
    : IUserProvider
{
    public async Task<User> Create(UserCreateRequest request, CancellationToken cancellationToken)
    {
        var res = await userDbContext.Users.AddAsync(new UserModel {
            UserId = Guid.NewGuid(),
            Email = request.Email.Trim(),
            Name = request.Name?.Trim(),
            FirstName = request.FirstName?.Trim(),
            LastName = request.LastName?.Trim(),
            CreatedTime = DateTime.UtcNow,
            AccessedTime = null,
            Description = request.Description,
            AuthCode = Guid.NewGuid().ToString(),
            IsDisabled = request.IsDisabled,
            IsEmailVerified = request.IsEmailVerified,
            IsPhoneVerified = request.IsPhoneVerified,
            PictureUrl = request.PictureUrl,
            Phone = request.Phone?.Trim(),
            IsBot = request.IsBot,
            ExData = request.ExData
        }, cancellationToken);

        await userDbContext.SaveChangesAsync(cancellationToken);

        memoryCache.Remove(GetCacheKeyForEmail(request.Email));
        return res.Entity.ToDto();
    }

    public async Task<User> Update(string userId, UserUpdateRequest request, CancellationToken cancellationToken)
    {
        var user = await userDbContext.Users.SingleAsync(x => x.UserId == Guid.Parse(userId), cancellationToken);
        if (request.Name != null) user.Name = request.Name?.Value?.Trim();
        if (request.FirstName != null) user.FirstName = request.FirstName?.Value?.Trim();
        if (request.LastName != null) user.LastName = request.LastName?.Value?.Trim();
        if (request.IsDisabled != null) user.IsDisabled = request.IsDisabled;
        if (request.IsPhoneVerified != null) user.IsPhoneVerified = request.IsPhoneVerified;
        if (request.IsEmailVerified != null) user.IsEmailVerified = request.IsEmailVerified;
        if (request.Phone != null) user.Phone = request.Phone?.Value?.Trim();
        if (request.PictureUrl != null) user.PictureUrl = request.PictureUrl?.Value?.Trim();
        if (request.Description != null) user.Description = request.Description;
        if (request.ExData != null) user.ExData = request.ExData;
        if (request.Email != null) user.Email = request.Email.Value.Trim();

        await userDbContext.SaveChangesAsync(cancellationToken);
        userAuthorizationCache.ClearUserItems(userId);
        return user.ToDto();
    }

    public async Task<User?> FindById(string userId, CancellationToken cancellationToken)
    {
        var user = await FindUserModel(userId, cancellationToken);
        return user?.ToDto();
    }

    // the cached user; an id of no one isn't kept, so made-up ids can't grow the cache
    private Task<UserModel?> FindUserModel(string userId, CancellationToken cancellationToken)
    {
        if (!Guid.TryParse(userId, out var uid))
            return Task.FromResult<UserModel?>(null);

        return userAuthorizationCache.GetOrCreateUserItemAsync(userId, "provider:user-model",
            async entry => {
                entry.SetAbsoluteExpiration(userProviderOptions.Value.CacheTimeout);
                var user = await userDbContext.Users.SingleOrDefaultAsync(x => x.UserId == uid, cancellationToken);
                if (user == null)
                    UserAuthorizationCache.RefuseEntry(entry);

                return user;
            });
    }

    public async Task<User> Get(string userId, CancellationToken cancellationToken)
    {
        var user = await FindById(userId,
            cancellationToken) ?? throw new NotExistsException("There is no user with the given id.");
        return user;
    }

    public async Task UpdateAccessedTime(string userId, CancellationToken cancellationToken)
    {
        var accessedTime = DateTime.UtcNow;
        var userGuid = Guid.Parse(userId);
        await userDbContext.Users
            .Where(x => x.UserId == userGuid)
            .ExecuteUpdateAsync(setters => setters.SetProperty(x => x.AccessedTime, accessedTime), cancellationToken);

        // the cached user takes the new time too, or each request until that copy expires would write it again
        var user = await FindUserModel(userId, cancellationToken);
        user?.AccessedTime = accessedTime;
    }

    public async Task Remove(string userId, CancellationToken cancellationToken)
    {
        userDbContext.ChangeTracker.Clear();

        var user = await userDbContext.Users.SingleAsync(x => x.UserId == Guid.Parse(userId), cancellationToken);
        userDbContext.Users.Remove(user);
        await userDbContext.SaveChangesAsync(cancellationToken);
        userAuthorizationCache.ClearUserItems(userId);
    }

    public async Task ResetAuthorizationCode(string userId, CancellationToken cancellationToken)
    {
        var user = await userDbContext.Users.SingleAsync(x => x.UserId == Guid.Parse(userId), cancellationToken);
        user.AuthCode = Guid.NewGuid().ToString();
        await userDbContext.SaveChangesAsync(cancellationToken);
        userAuthorizationCache.ClearUserItems(userId);
    }

    public async Task<User?> FindByEmail(string email, CancellationToken cancellationToken)
    {
        email = email.Trim();
        var user = await userDbContext.Users.SingleOrDefaultAsync(x => x.Email == email, cancellationToken);
        return user?.ToDto();
    }

    public async Task<User> GetByEmail(string email, CancellationToken cancellationToken)
    {
        var user = await FindByEmail(email,
            cancellationToken) ?? throw new NotExistsException("There is no user with the given email.");
        return user;
    }

    public async Task<ListResult<User>> GetUsers(
        string? search = null, string? firstName = null, string? lastName = null,
        IEnumerable<string>? userIds = null, bool? isBot = null,
        int recordIndex = 0, int? recordCount = null, CancellationToken cancellationToken = default)
    {
        search = search?.Trim();
        recordCount ??= int.MaxValue;
        if (!Guid.TryParse(search, out var searchGuid)) searchGuid = Guid.Empty;

        // compare as Guid, not string: string-casting the column is not sargable and its casing
        // differs between providers (SQLite compares case-sensitively)
        var userIdGuids = userIds?.Select(Guid.Parse).ToArray();

        await using var trans = await userDbContext.WithNoLockTransactionForRead(cancellationToken);
        var query = userDbContext.Users
            .Where(x =>
                (isBot == null || x.IsBot == isBot) &&
                (userIdGuids == null || ((IEnumerable<Guid>)userIdGuids).Contains(x.UserId)) &&
                (firstName == null || (x.FirstName != null && x.FirstName.StartsWith(firstName))) &&
                (lastName == null || (x.LastName != null && x.LastName.StartsWith(lastName))))
            .Where(x =>
                string.IsNullOrEmpty(search) ||
                (x.UserId == searchGuid && searchGuid != Guid.Empty) ||
                (x.FirstName != null && x.FirstName.StartsWith(search)) ||
                (x.LastName != null && x.LastName.StartsWith(search)) ||
                (x.Email != null && x.Email.StartsWith(search)));

        var results = await query
            .OrderBy(x => x.Email)
            .Skip(recordIndex)
            .Take(recordCount ?? int.MaxValue)
            .ToArrayAsync(cancellationToken);

        var ret = new ListResult<User> {
            TotalCount = results.Length < recordCount
                ? recordIndex + results.Length
                : await query.CountAsync(cancellationToken),
            Items = results.Select(x => x.ToDto()).ToArray()
        };

        return ret;
    }

    private static string GetCacheKeyForEmail(string email)
    {
        return $"graymint:auth:user-provider:user-model:email={email}";
    }
}