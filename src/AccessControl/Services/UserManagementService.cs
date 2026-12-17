using AccessControl.Data;
using AccessControl.Security;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;

namespace AccessControl.Services;

public sealed record UserRow(Guid Id, string UserName, string DepartmentCode, bool IsEnabled, bool IsSuperAdmin);
public sealed record UserPage(List<UserRow> Items, int Total);
public sealed record UserDetail(UserRow User, Guid[] RoleIds, AttributeInput[] Attributes);
//拥有用户+角色+属性的混合变量  

public sealed record AttributeInput(string Key, string Value);

public sealed class UserManagementService(IDbContextFactory<AuthDbContext> factory, AppAuthorizer authorizer,
    MutationGate gate, IPasswordHasher<SysUser> hasher, UserAuthSnapshotService snapshots,
    SessionInvalidator invalidator, CurrentUserContext current)
{
    public async Task<UserPage> ListAsync(string search = "", int page = 1, int pageSize = 10)
        //三个都是默认参数  
    {
        var subject = await authorizer.RequireAsync("user:view");
        await using var db = await factory.CreateDbContextAsync();
        var query = db.Users.AsNoTracking().Where(UserDataScope.Filter(subject, "user:view"));
        /*
         * query是一个查询对象
        UserDataScope.Filter(subject, "user:view")返回的是一个方法，意思是当前登录用户可以查看用户表中的哪些用户
         */
        if (!string.IsNullOrWhiteSpace(search))
            //IsNullOrWhiteSpace 是空返回True否则为False
            query = query.Where(u => u.UserName.Contains(search));
        //在当前query里面寻找对应的search
        pageSize = Math.Clamp(pageSize, 1, 100);
        //把每页数量和页码限制在允许的范围内。    
        page = Math.Clamp(page, 1, 100000);
        //页码最小是第 1 页，最大是第 100000 页。
        var total = await query.CountAsync();
        var rows = await query.OrderBy(u => u.UserName).Skip((page - 1) * pageSize).Take(pageSize)
            .Select(u => new UserRow(u.Id, u.UserName, u.DepartmentCode, u.IsEnabled, u.IsSuperAdmin)).ToListAsync();
        //ToListAsync()表示已经被执行了
        return new(rows, total);
    }

    public async Task<UserDetail> GetAsync(Guid id)
    {
        await authorizer.RequireAsync("user:view");
        await using var db = await factory.CreateDbContextAsync();
        var user = await db.Users.AsNoTracking()
            .Include(u => u.UserRoles) //关联用户角色
            .Include(u => u.Attributes)//关联用户属性
            .AsSingleQuery()//使用一条 SQL 查询加载这些数据
            .SingleOrDefaultAsync(u => u.Id == id) //执行查询，查找 ID 等于 id 的用户
            ?? throw new AppException("用户不存在。");
        //user表示被编辑用户
        await authorizer.RequireResourceAsync("user:view", user);
        return new(new(user.Id, user.UserName, user.DepartmentCode, user.IsEnabled, user.IsSuperAdmin),
            user.UserRoles.Select(x => x.RoleId).ToArray(), user.Attributes.Select(a => new AttributeInput(a.AttrKey, a.AttrValue)).ToArray());
    }

    public async Task CreateAsync(string name, string password, string department)
    {
        name = AuthService.ValidateUserName(name); AuthService.ValidatePassword(password); department = CleanDepartment(department);
        using var lease = await gate.EnterAsync();
        //当程序离开 lease 所在的作用域时，编译器会保证调用 lease.Dispose()。
        await authorizer.RequireSuperAdminAsync("user:create");
        //检查用户是否有用户创造权限
        await using var db = await factory.CreateDbContextAsync();
        var normalized = name.ToUpperInvariant();
        if (await db.Users.AnyAsync(u => u.NormalizedUserName == normalized)) throw new AppException("用户名已存在。");
        var user = new SysUser { UserName = name, NormalizedUserName = normalized, DepartmentCode = department };
        user.PasswordHash = hasher.HashPassword(user, password);
        db.Users.Add(user);
        await db.SaveChangesAsync();
    }

    public async Task UpdateAsync(Guid id, string department, bool enabled)
    {
        department = CleanDepartment(department);
        using var lease = await gate.EnterAsync();
        var subject = await authorizer.RequireAsync("user:edit");
        await using var db = await factory.CreateDbContextAsync();
        await using var tx = await db.Database.BeginTransactionAsync();
        var user = await LoadForEdit(db, id, subject, "user:edit");
        if (id == subject.Id && !enabled) throw new AppException("不能停用当前账号。");
        if (user.IsSuperAdmin && !enabled && await db.Users.CountAsync(u => u.IsSuperAdmin && u.IsEnabled) <= 1)
            throw new AppException("必须保留至少一个启用的超级管理员。");
        user.DepartmentCode = department; user.IsEnabled = enabled;
        // Check destination as well as source: a department admin cannot move users out of scope.
        await authorizer.RequireResourceAsync("user:edit", user);
        var old = await RotateAsync(db, user);
        await db.SaveChangesAsync(); await tx.CommitAsync(); await NotifyAsync(user, old);
    }

    public async Task ResetPasswordAsync(Guid id, string password)
    {
        AuthService.ValidatePassword(password);
        using var lease = await gate.EnterAsync();
        var subject = await authorizer.RequireAsync("user:reset-password");
        //检查不通过，会抛出异常，打断当前正常执行流程，后面的代码不会继续执行。
        await using var db = await factory.CreateDbContextAsync();
        await using var tx = await db.Database.BeginTransactionAsync();
        var user = await LoadForEdit(db, id, subject, "user:reset-password");
        // Resetting an administrator's password would let a scoped operator take over their account.
        if (!subject.IsSuperAdmin && (user.IsSuperAdmin || await db.UserRoles.AnyAsync(x => x.UserId == id)))
            throw new AppException("有角色的账号仅允许超级管理员重置密码。");
        user.PasswordHash = hasher.HashPassword(user, password); user.FailedLoginCount = 0; user.LockoutEndUtc = null;
        var old = await RotateAsync(db, user);
        await db.SaveChangesAsync(); await tx.CommitAsync(); await NotifyAsync(user, old);
    }

    public async Task ChangeOwnPasswordAsync(string oldPassword, string newPassword)
    {
        AuthService.ValidatePassword(newPassword);
        if (oldPassword.Length > 128) throw new AppException("原密码错误。");
        using var lease = await gate.EnterAsync();
        var subject = await snapshots.GetAsync(current.Principal) ?? throw new AppException("请重新登录。");
        await using var db = await factory.CreateDbContextAsync();
        await using var tx = await db.Database.BeginTransactionAsync();
        var user = await db.Users.SingleAsync(u => u.Id == subject.Id);
        if (hasher.VerifyHashedPassword(user, user.PasswordHash, oldPassword) == PasswordVerificationResult.Failed)
            throw new AppException("原密码错误。");
        user.PasswordHash = hasher.HashPassword(user, newPassword);
        var old = await RotateAsync(db, user);
        await db.SaveChangesAsync(); 
        await tx.CommitAsync();
        await NotifyAsync(user, old);
    }

    public async Task SetGrantsAsync(Guid id, Guid[] roleIds, AttributeInput[] attributes)
    {
        roleIds = roleIds.Distinct().ToArray();
        attributes = attributes.Select(a => new AttributeInput(a.Key.Trim(), a.Value.Trim())).Distinct().ToArray();
        if (attributes.Length > 100 || attributes.Any(a => a.Key.Length is < 1 or > 64 || a.Value.Length is < 1 or > 128))
            throw new AppException("属性最多 100 项，键为 1～64 字符，值为 1～128 字符。");
        using var lease = await gate.EnterAsync();
        await authorizer.RequireSuperAdminAsync("user:grant");
        await using var db = await factory.CreateDbContextAsync();
        await using var tx = await db.Database.BeginTransactionAsync();
        var user = await db.Users.SingleOrDefaultAsync(u => u.Id == id) ?? throw new AppException("用户不存在。");
        if (await db.Roles.CountAsync(r => roleIds.Contains(r.Id)) != roleIds.Length) throw new AppException("角色不存在。");
        await db.UserRoles.Where(x => x.UserId == id).ExecuteDeleteAsync();
        await db.UserAttributes.Where(x => x.UserId == id).ExecuteDeleteAsync();
        db.UserRoles.AddRange(roleIds.Select(role => new SysUserRole { UserId = id, RoleId = role }));
        db.UserAttributes.AddRange(attributes.Select(a => new SysUserAttribute { UserId = id, AttrKey = a.Key, AttrValue = a.Value }));
        var old = await RotateAsync(db, user);
        await db.SaveChangesAsync(); await tx.CommitAsync(); await NotifyAsync(user, old);
    }

    public async Task DeleteAsync(Guid id)
    {
        using var lease = await gate.EnterAsync();
        var subject = await authorizer.RequireSuperAdminAsync("user:delete");
        await using var db = await factory.CreateDbContextAsync();
        var user = await db.Users.SingleOrDefaultAsync(u => u.Id == id) ?? throw new AppException("用户不存在。");
        if (subject.Id == id || user.IsSuperAdmin) throw new AppException("不能删除当前账号或超级管理员。");
        db.Users.Remove(user); await db.SaveChangesAsync(); await NotifyAsync(user, user.SecurityStamp);
    }

    private async Task<SysUser> LoadForEdit(AuthDbContext db, Guid id, UserAuthSnapshot subject, string permission)
    {
        var user = await db.Users.SingleOrDefaultAsync(u => u.Id == id) ?? throw new AppException("用户不存在。");
        if (user.IsSuperAdmin && !subject.IsSuperAdmin) throw new AppException("不能修改超级管理员。");
        // Department is an authorization attribute: only superadmins may edit their own account scope.
        if (id == subject.Id && !subject.IsSuperAdmin) throw new AppException("不能通过管理接口修改自己的账号；请在首页修改密码。");
        await authorizer.RequireResourceAsync(permission, user);
        return user;
    }
    internal static async Task<string> RotateAsync(AuthDbContext db, SysUser user)
    {
        var old = user.SecurityStamp; user.SecurityStamp = Guid.NewGuid().ToString("N");
        await db.RefreshTokens.Where(t => t.UserId == user.Id).ExecuteUpdateAsync(s => s.SetProperty(t => t.IsRevoked, true));
        return old;
    }
    
    //移除Redis中旧的JWT因为内部存在属性修改了，并且通知当前id状态的Provider要求重新登录了
    private async Task NotifyAsync(SysUser user, string old) { await snapshots.RemoveAsync(user.Id, old); invalidator.Publish(user.Id); }
    private static string CleanDepartment(string department)
    {
        department = department.Trim();
        if (department.Length > 64) throw new AppException("部门编码不能超过 64 字符。");
        return department;
    }
}
