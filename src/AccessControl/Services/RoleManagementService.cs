using AccessControl.Data;
using AccessControl.Security;
using Microsoft.EntityFrameworkCore;

namespace AccessControl.Services;

public sealed record RoleRow(Guid Id, string Code, string Name, DataScope DataScope, bool IsEnabled, Guid[] PermissionIds);
public sealed record PermissionRow(Guid Id, Guid? ParentId, string Code, string Name, PermissionType Type);

public sealed class RoleManagementService(IDbContextFactory<AuthDbContext> factory, AppAuthorizer authorizer,
    MutationGate gate, UserAuthSnapshotService snapshots, SessionInvalidator invalidator)
{
    public async Task<List<RoleRow>> ListAsync()
    {
        await authorizer.RequireSuperAdminAsync("role:manage");
        //查找该脚色是否有该权限
        await using var db = await factory.CreateDbContextAsync();
        var roles = await db.Roles.AsNoTracking().Include(r => r.RolePermissions).OrderBy(r => r.Code).ToListAsync();
        //Include(r => r.RolePermissions)	同时加载角色对应的 SysRolePermission 关联记录
        return roles.Select(r => new RoleRow(r.Id, r.Code, r.Name, r.DataScope, r.IsEnabled, r.RolePermissions.Select(p => p.PermissionId).ToArray())).ToList();
    }
    public async Task<List<PermissionRow>> PermissionsAsync()
    {
        await authorizer.RequireSuperAdminAsync("role:manage");
        await using var db = await factory.CreateDbContextAsync();
        return await db.Permissions.OrderBy(p => p.Code).Select(p => new PermissionRow(p.Id, p.ParentId, p.Code, p.Name, p.PermissionType)).ToListAsync();
    }
    public async Task SaveAsync(Guid? id, string code, string name, DataScope scope, bool enabled, Guid[] permissionIds)
    {
        code = AuthService.ValidateUserName(code).ToUpperInvariant(); name = name.Trim(); permissionIds = permissionIds.Distinct().ToArray();
        if (name.Length is < 1 or > 64 || !Enum.IsDefined(scope)) throw new AppException("角色名称或数据范围无效。");
        using var lease = await gate.EnterAsync();
        await authorizer.RequireSuperAdminAsync("role:manage");
        await using var db = await factory.CreateDbContextAsync();
        await using var tx = await db.Database.BeginTransactionAsync();
        if (await db.Roles.AnyAsync(r => r.Code == code && r.Id != id)) throw new AppException("角色编码已存在。");
        if (await db.Permissions.CountAsync(p => permissionIds.Contains(p.Id)) != permissionIds.Length) throw new AppException("权限点无效。");
        var role = id is null ? new SysRole() : await db.Roles.SingleOrDefaultAsync(r => r.Id == id) ?? throw new AppException("角色不存在。");
        if (id is null) db.Roles.Add(role);
        role.Code = code; role.Name = name; role.DataScope = scope; role.IsEnabled = enabled;
        await db.RolePermissions.Where(p => p.RoleId == role.Id).ExecuteDeleteAsync();
        db.RolePermissions.AddRange(permissionIds.Select(p => new SysRolePermission { RoleId = role.Id, PermissionId = p }));
        var users = await db.Users.Where(u => u.UserRoles.Any(ur => ur.RoleId == role.Id)).ToListAsync();
        var previous = new Dictionary<Guid, string>();
        foreach (var user in users) previous[user.Id] = await UserManagementService.RotateAsync(db, user);
        await db.SaveChangesAsync(); await tx.CommitAsync();
        foreach (var user in users) { await snapshots.RemoveAsync(user.Id, previous[user.Id]); invalidator.Publish(user.Id); }
    }

    public async Task DeleteAsync(Guid id)
    {
        using var lease = await gate.EnterAsync();
        await authorizer.RequireSuperAdminAsync("role:manage");
        await using var db = await factory.CreateDbContextAsync();
        await using var tx = await db.Database.BeginTransactionAsync();
        var role = await db.Roles.SingleOrDefaultAsync(r => r.Id == id) ?? throw new AppException("角色不存在。");
        var users = await db.Users.Where(u => u.UserRoles.Any(ur => ur.RoleId == id)).ToListAsync();
        var previous = new Dictionary<Guid, string>();
        foreach (var user in users) previous[user.Id] = await UserManagementService.RotateAsync(db, user);
        db.Roles.Remove(role); await db.SaveChangesAsync(); await tx.CommitAsync();
        foreach (var user in users) { await snapshots.RemoveAsync(user.Id, previous[user.Id]); invalidator.Publish(user.Id); }
    }
}
