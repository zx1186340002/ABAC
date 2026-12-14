using Microsoft.EntityFrameworkCore;

namespace AccessControl.Data;

public sealed class AuthDbContext(DbContextOptions<AuthDbContext> options) : DbContext(options)
{
    public DbSet<SysUser> Users => Set<SysUser>();
    public DbSet<SysRole> Roles => Set<SysRole>();
    public DbSet<SysPermission> Permissions => Set<SysPermission>();
    public DbSet<SysUserRole> UserRoles => Set<SysUserRole>();
    public DbSet<SysRolePermission> RolePermissions => Set<SysRolePermission>();
    public DbSet<SysUserAttribute> UserAttributes => Set<SysUserAttribute>();
    public DbSet<SysRefreshToken> RefreshTokens => Set<SysRefreshToken>();

    protected override void OnModelCreating(ModelBuilder b)
    {
        b.Entity<SysUser>(e => {
            e.ToTable("SysUser"); e.HasKey(x => x.Id);
            e.HasIndex(x => x.UserName).IsUnique(); e.HasIndex(x => x.NormalizedUserName).IsUnique();
            e.Property(x => x.UserName).HasMaxLength(64);
            e.Property(x => x.SecurityStamp).IsConcurrencyToken();
            e.HasMany(x => x.Attributes).WithOne(x => x.User).HasForeignKey(x => x.UserId);
        });
        b.Entity<SysRole>(e => { e.ToTable("SysRole"); e.HasKey(x => x.Id); e.HasIndex(x => x.Code).IsUnique(); });
        b.Entity<SysPermission>(e => {
            e.ToTable("SysPermission"); e.HasKey(x => x.Id); e.HasIndex(x => x.Code).IsUnique();
            e.HasOne<SysPermission>().WithMany().HasForeignKey(x => x.ParentId).OnDelete(DeleteBehavior.Restrict);
        });
        b.Entity<SysUserRole>(e => {
            e.ToTable("SysUserRole"); e.HasKey(x => new { x.UserId, x.RoleId });
            e.HasOne(x => x.User).WithMany(x => x.UserRoles).HasForeignKey(x => x.UserId);
            e.HasOne(x => x.Role).WithMany().HasForeignKey(x => x.RoleId);
        });
        b.Entity<SysRolePermission>(e => {
            e.ToTable("SysRolePermission"); e.HasKey(x => new { x.RoleId, x.PermissionId });
            e.HasOne(x => x.Role).WithMany(x => x.RolePermissions).HasForeignKey(x => x.RoleId);
            e.HasOne(x => x.Permission).WithMany().HasForeignKey(x => x.PermissionId);
        });
        b.Entity<SysUserAttribute>(e => {
            e.ToTable("SysUserAttribute"); e.HasKey(x => x.Id);
            e.HasIndex(x => new { x.UserId, x.AttrKey, x.AttrValue }).IsUnique();
        });
        b.Entity<SysRefreshToken>(e => {
            e.ToTable("SysRefreshToken"); e.HasKey(x => x.Id); e.HasIndex(x => x.TokenHash).IsUnique();
            e.HasIndex(x => x.FamilyId); e.HasIndex(x => x.ExpiresAtUtc);
            e.HasOne(x => x.User).WithMany().HasForeignKey(x => x.UserId);
        });
    }
}
