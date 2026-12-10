using System.Data;
using GrayMint.Authorization.Abstractions;
using GrayMint.Authorization.RoleManagement.RoleProviders.Models;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Storage;

namespace GrayMint.Authorization.RoleManagement.RoleProviders.Persistence;

public class RoleDbContext : DbContext
{
    public const string Schema = AuthorizationConstants.DatabaseSchemePrefix + "role";

    internal virtual DbSet<UserRoleModel> UserRoles => Set<UserRoleModel>();

    public RoleDbContext()
    {
    }

    public RoleDbContext(DbContextOptions<RoleDbContext> options)
        : base(options)
    {
    }

    public async Task<IDbContextTransaction?> WithNoLockTransaction(CancellationToken cancellationToken)
    {
        return Database.CurrentTransaction == null && Database.IsRelational()
            ? await Database.BeginTransactionAsync(IsolationLevel.ReadUncommitted, cancellationToken)
            : null;
    }

    // The library's own reads. PostgreSQL, at its read-committed default, reads uncommitted as committed, a snapshot a
    // statement, and never blocks a writer, so there such a read is the same with no transaction, whose end costs a round
    // trip. Under an ambient transaction a read goes as it always did.
    internal Task<IDbContextTransaction?> WithNoLockTransactionForRead(CancellationToken cancellationToken)
    {
        return Database.ProviderName == "Npgsql.EntityFrameworkCore.PostgreSQL" && System.Transactions.Transaction.Current == null
            ? Task.FromResult<IDbContextTransaction?>(null)
            : WithNoLockTransaction(cancellationToken);
    }

    protected override void ConfigureConventions(
        ModelConfigurationBuilder configurationBuilder)
    {
        configurationBuilder.Properties<DateTime>()
            .HavePrecision(0);

        configurationBuilder.Properties<string>()
            .HaveMaxLength(400);
    }

    private bool IsSchemaSupported =>
        Database.ProviderName?.Contains("Sqlite") == false &&
        Database.ProviderName?.Contains("InMemory") == false;

    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        base.OnModelCreating(modelBuilder);

        // add default schema only for supported databases
        if (IsSchemaSupported)
            modelBuilder.HasDefaultSchema(Schema);

        modelBuilder.Entity<UserRoleModel>(entity => {
            entity
                .HasKey(e => e.UserRoleId);

            entity
                .HasIndex(e => new { AppId = e.ResourceId, e.UserId, e.RoleId })
                .IsUnique();

            entity
                .HasIndex(e => e.UserId);

            entity.Property(x => x.ResourceId)
                .HasMaxLength(100);
        });
    }
}