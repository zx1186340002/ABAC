using AccessControl.Data;
using AccessControl.Security;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;

namespace AccessControl.Services;

public sealed record UserRow(Guid Id, string UserName, string DepartmentCode, bool IsEnabled, bool IsSuperAdmin);


public sealed record UserPage(List<UserRow> Items, int Total);
<<<<<<< HEAD
public sealed record UserDetail(UserRow User, Guid[] RoleIds, AttributeInput[] Attributes);
=======


public sealed record UserAudit(Guid? CreatedByUserId, string? CreatedByUserName, DateTime? CreatedAtUtc,
    Guid? UpdatedByUserId, string? UpdatedByUserName, DateTime? UpdatedAtUtc)
{
    public static UserAudit From(SysUser user) => new(user.CreatedByUserId, user.CreatedByUserName, user.CreatedAtUtc,
        user.UpdatedByUserId, user.UpdatedByUserName, user.UpdatedAtUtc);
}
public sealed record UserDetail(UserRow User, Guid[] RoleIds, AttributeInput[] Attributes, UserAudit Audit, string[] RoleNames);
//拥有用户+角色+属性的混合变量  

>>>>>>> Harry
public sealed record AttributeInput(string Key, string Value);


public sealed record OwnAttributeRow(string Code, string Name, string[] Values);

public sealed class UserManagementService(IDbContextFactory<AuthDbContext> factory, AppAuthorizer authorizer,
    MutationGate gate, IPasswordHasher<SysUser> hasher, UserAuthSnapshotService snapshots,
    SessionInvalidator invalidator, CurrentUserContext current, AttributeRules rules)
{
    public async Task<List<AttributeDefinitionRow>> AttributeDefinitionsAsync()
    {
        await authorizer.RequireAsync("user:view");
        await using var db = await factory.CreateDbContextAsync();
        return (await db.AttributeDefinitions.AsNoTracking().Where(d => d.Code != AccessHours.Key).OrderBy(d => d.Name).ToListAsync())
            .Select(d => new AttributeDefinitionRow(d.Id, d.Code, d.Name, AttributeManagementService.Options(d), d.TargetKey)).ToList();
    }

    public async Task<OwnAttributeRow[]> OwnAttributesAsync()
    {
        var subject = await snapshots.GetAsync(current.Principal) ?? throw new AppException("请重新登录。");
        if (!AccessHours.Allows(subject)) throw new AppException("当前不在允许访问时段内。");
        await using var db = await factory.CreateDbContextAsync();
        var definitions = await db.AttributeDefinitions.AsNoTracking().Where(d => d.Code != AccessHours.Key).OrderBy(d => d.Name).ToListAsync();
        return 
            definitions.
            Select(d => new OwnAttributeRow(d.Code, d.Name,
            subject.IsSuperAdmin ? AttributeManagementService.Options(d)
                : subject.Attributes.TryGetValue(d.Code, out var values) ? values.Where(v => AttributeManagementService.Options(d).Contains(v)).Order().ToArray() : [])).ToArray();
    }

    public async Task<string[]> OwnRoleNamesAsync()
    {
        var subject = await snapshots.GetAsync(current.Principal) ?? throw new AppException("请重新登录。");
        if (!AccessHours.Allows(subject)) throw new AppException("当前时间不在账号允许访问的北京时间时段内。");
        await using var db = await factory.CreateDbContextAsync();
        return await db.UserRoles.AsNoTracking().Where(r => r.UserId == subject.Id && r.Role.IsEnabled)
            .OrderBy(r => r.Role.Name).Select(r => r.Role.Name).ToArrayAsync();
        //查询当前用户已分配、并且处于启用状态的角色，按角色名称排序，最后返回角色名称数组
    }

    public async Task<UserPage> ListAsync(string search = "", int page = 1, int pageSize = 10)
    {
        var subject = await authorizer.RequireAsync("user:view");
        await using var db = await factory.CreateDbContextAsync();
<<<<<<< HEAD
        var query = db.Users.AsNoTracking().Where(UserDataScope.Filter(subject, "user:view"));
        if (!string.IsNullOrWhiteSpace(search)) query = query.Where(u => u.UserName.Contains(search));
        pageSize = Math.Clamp(pageSize, 1, 100); page = Math.Clamp(page, 1, 100000);
        var total = await query.CountAsync();
        var rows = await query.OrderBy(u => u.UserName).Skip((page - 1) * pageSize).Take(pageSize)
            .Select(u => new UserRow(u.Id, u.UserName, u.DepartmentCode, u.IsEnabled, u.IsSuperAdmin)).ToListAsync();
=======
        var query = db.Users.AsNoTracking().Where(await rules.DataScopeAsync(subject, "user:view"));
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
            .Select(u => new UserRow(u.Id, u.UserName, "", u.IsEnabled, u.IsSuperAdmin)).ToListAsync();
        //ToListAsync()表示已经被执行了
>>>>>>> Harry
        return new(rows, total);
    }

    public async Task<UserDetail> GetAsync(Guid id)
    {
        await authorizer.RequireAsync("user:view");
        await using var db = await factory.CreateDbContextAsync();
<<<<<<< HEAD
        var user = await db.Users.AsNoTracking().Include(u => u.UserRoles).Include(u => u.Attributes).AsSingleQuery().SingleOrDefaultAsync(u => u.Id == id)
=======
        var user = await db.Users.AsNoTracking()
            .Include(u => u.UserRoles).ThenInclude(r => r.Role) //关联用户角色
            .Include(u => u.Attributes)//关联用户属性
            .AsSingleQuery()//使用一条 SQL 查询加载这些数据
            .SingleOrDefaultAsync(u => u.Id == id) //执行查询，查找 ID 等于 id 的用户
>>>>>>> Harry
            ?? throw new AppException("用户不存在。");
        await authorizer.RequireResourceAsync("user:view", user);
        return new(new(user.Id, user.UserName, "", user.IsEnabled, user.IsSuperAdmin),
            user.UserRoles.Select(x => x.RoleId).ToArray(), user.Attributes.Select(a => new AttributeInput(a.AttrKey, a.AttrValue)).ToArray(), UserAudit.From(user),
            user.UserRoles.Select(x => x.Role.Name).Order().ToArray());
    }

    public async Task CreateAsync(string name, string password, string department = "", string[]? accessHours = null)
    {
        name = AuthService.ValidateUserName(name); AuthService.ValidatePassword(password);
        if (!string.IsNullOrWhiteSpace(department)) throw new AppException("固定部门资料已停用，请在用户属性中分配部门。");
        using var lease = await gate.EnterAsync();
<<<<<<< HEAD
        await authorizer.RequireSuperAdminAsync("user:create");
=======
        //当程序离开 lease 所在的作用域时，编译器会保证调用 lease.Dispose()。
        var subject = await authorizer.RequireSuperAdminAsync("user:create");
        //检查用户是否有用户创造权限
>>>>>>> Harry
        await using var db = await factory.CreateDbContextAsync();
        var normalized = name.ToUpperInvariant();
        if (await db.Users.AnyAsync(u => u.NormalizedUserName == normalized)) throw new AppException("用户名已存在。", "UserName");
        var user = new SysUser { UserName = name, NormalizedUserName = normalized };
        user.Attributes.AddRange((accessHours ?? [AccessHours.AllDay]).Select(value =>
            new SysUserAttribute { UserId = user.Id, AttrKey = AccessHours.Key, AttrValue = AccessHours.Normalize(value) }));
        // 普通用户的自定义属性初始为空；在编辑用户时逐项分配。
        await AttributeManagementService.ValidateAsync(db, user.Attributes.Select(a => new AttributeInput(a.AttrKey, a.AttrValue)).ToArray());
        await authorizer.RequireResourceAsync("user:create", user);
        user.PasswordHash = hasher.HashPassword(user, password);
<<<<<<< HEAD
        db.Users.Add(user); await db.SaveChangesAsync();
=======
        user.RecordCreated(subject.Id, subject.UserName);
        db.Users.Add(user);
        await db.SaveChangesAsync();
>>>>>>> Harry
    }

    // 状态编辑不提交旧部门值，避免覆盖既有资料或影响旧规则。
    public Task UpdateAsync(Guid id, bool enabled) => UpdateAsync(id, null, enabled);

    public async Task UpdateAsync(Guid id, string? department, bool enabled)
    {
        if (department is not null) throw new AppException("固定部门资料已停用，请在用户属性中分配部门。");
        using var lease = await gate.EnterAsync();
        var subject = await authorizer.RequireAsync("user:edit");
        await using var db = await factory.CreateDbContextAsync();
        await using var tx = await db.Database.BeginTransactionAsync();
        var user = await LoadForEdit(db, id, subject, "user:edit");
        if (id == subject.Id && !enabled) throw new AppException("不能停用当前账号。", "IsEnabled");
        if (user.IsSuperAdmin && !enabled && await db.Users.CountAsync(u => u.IsSuperAdmin && u.IsEnabled) <= 1)
            throw new AppException("必须保留至少一个启用的超级管理员。", "IsEnabled");
        if (user.IsEnabled == enabled) return;
        user.IsEnabled = enabled;
        // 状态修改仍须满足目标用户的属性范围。
        await authorizer.RequireResourceAsync("user:edit", user);
        user.RecordUpdated(subject.Id, subject.UserName);
        var old = await RotateAsync(db, user);
        await db.SaveChangesAsync(); await tx.CommitAsync(); await NotifyAsync(user, old);
    }

    public async Task ResetPasswordAsync(Guid id, string password)
    {
        AuthService.ValidatePassword(password);
        using var lease = await gate.EnterAsync();
        var subject = await authorizer.RequireAsync("user:reset-password");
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

    //更改密码
    public async Task ChangeOwnPasswordAsync(string oldPassword, string newPassword)
    {
        AuthService.ValidatePassword(newPassword);
        if (oldPassword.Length > 128) throw new AppException("原密码错误。", "OldPassword");
        using var lease = await gate.EnterAsync();
        var subject = await snapshots.GetAsync(current.Principal) ?? throw new AppException("请重新登录。");
        if (!AccessHours.Allows(subject)) throw new AppException("当前时间不在账号允许访问的北京时间时段内。");
        await using var db = await factory.CreateDbContextAsync();
        await using var tx = await db.Database.BeginTransactionAsync();
        var user = await db.Users.SingleAsync(u => u.Id == subject.Id);
        if (hasher.VerifyHashedPassword(user, user.PasswordHash, oldPassword) == PasswordVerificationResult.Failed)
            throw new AppException("原密码错误。", "OldPassword");
        user.PasswordHash = hasher.HashPassword(user, newPassword);
        var old = await RotateAsync(db, user);
        await db.SaveChangesAsync(); await tx.CommitAsync(); await NotifyAsync(user, old);
    }

    public async Task SetGrantsAsync(Guid id, Guid[] roleIds, AttributeInput[] attributes)
    {
        roleIds = roleIds.Distinct().ToArray();
        using var lease = await gate.EnterAsync();
        var subject = await authorizer.RequireSuperAdminAsync("user:grant");
        if (id == subject.Id) throw new AppException("不能修改自己的角色或授权属性，请由其他有权限的管理员操作。");
        await authorizer.RequireUserActionAsync("edit-grants", id);
        await authorizer.RequireAsync(AttributeManagementService.ManagePermission);
        await using var db = await factory.CreateDbContextAsync();
        await using var tx = await db.Database.BeginTransactionAsync();
        var user = await db.Users.SingleOrDefaultAsync(u => u.Id == id) ?? throw new AppException("用户不存在。");
        attributes = await AttributeManagementService.ValidateAsync(db, attributes, user.IsSuperAdmin);
        if (await db.Roles.CountAsync(r => roleIds.Contains(r.Id)) != roleIds.Length) throw new AppException("角色不存在。");
        var previousRoles = await db.UserRoles.Where(r => r.UserId == id).Select(r => r.RoleId).ToArrayAsync();
        var previousAttributes = await db.UserAttributes.Where(a => a.UserId == id).Select(a => new AttributeInput(a.AttrKey, a.AttrValue)).ToArrayAsync();
        if (previousRoles.ToHashSet().SetEquals(roleIds) && previousAttributes.ToHashSet().SetEquals(attributes)) return;
        user.RecordUpdated(subject.Id, subject.UserName);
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
        var user = await db.Users.Include(u => u.Attributes).SingleOrDefaultAsync(u => u.Id == id) ?? throw new AppException("用户不存在。");
        if (subject.Id == id || user.IsSuperAdmin) throw new AppException("不能删除当前账号或超级管理员。");
        await authorizer.RequireResourceAsync("user:delete", user);
        db.Users.Remove(user); await db.SaveChangesAsync(); await NotifyAsync(user, user.SecurityStamp);
    }

    private async Task<SysUser> LoadForEdit(AuthDbContext db, Guid id, UserAuthSnapshot subject, string permission)
    {
        var user = await db.Users.Include(u => u.Attributes).SingleOrDefaultAsync(u => u.Id == id) ?? throw new AppException("用户不存在。");
        if (user.IsSuperAdmin && !subject.IsSuperAdmin) throw new AppException("不能修改超级管理员。");
        // 仅超级管理员允许通过管理接口修改自己的账号。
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
    private async Task NotifyAsync(SysUser user, string old) { await snapshots.RemoveAsync(user.Id, old); invalidator.Publish(user.Id); }
    public static string CleanDepartment(string department)
    {
        department = department.Trim();
        if (department.Length is < 1 or > 64) throw new AppException("部门编码必填，长度为 1～64 字符。", "DepartmentCode");
        return department;
    }
}
