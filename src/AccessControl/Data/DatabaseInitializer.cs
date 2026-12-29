using System.Security.Cryptography;
using System.Text.Json;
using AccessControl.Services;
using AccessControl.Security;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;

namespace AccessControl.Data;

public static class DatabaseInitializer
{
    public static async Task InitializeAsync(IServiceProvider services, IConfiguration configuration, IWebHostEnvironment environment)
    {
        using var scope = services.CreateScope();
        var factory = scope.ServiceProvider.GetRequiredService<IDbContextFactory<AuthDbContext>>();
        await using var db = await factory.CreateDbContextAsync();
        await db.Database.MigrateAsync();
        await db.Database.ExecuteSqlRawAsync("PRAGMA journal_mode=WAL;");
        await UpgradeExistingAsync(db);
        if (await db.Users.AnyAsync()) return;
        var password = configuration["Bootstrap:Password"];
        if (string.IsNullOrWhiteSpace(password))
        {
            if (!environment.IsDevelopment()) throw new InvalidOperationException("首次运行必须配置 Bootstrap__Password。");
            password = "Aa1!" + Convert.ToHexString(RandomNumberGenerator.GetBytes(12));
            var path = Path.Combine(environment.ContentRootPath, "App_Data",
                configuration.GetValue<bool>("Demo:Enabled") ? "bootstrap-demo-admin.txt" : "bootstrap-admin.txt");
            await File.WriteAllTextAsync(path, password);
            services.GetRequiredService<ILoggerFactory>().CreateLogger("Bootstrap").LogWarning("首次管理员密码已保存到 {Path}，登录后请修改密码并删除该文件。", path);
        }
        AuthService.ValidatePassword(password);
        var name = AuthService.ValidateUserName(configuration["Bootstrap:UserName"] ?? "admin");
        var admin = new SysUser { UserName = name, NormalizedUserName = name.ToUpperInvariant(), IsSuperAdmin = true };
        admin.RecordCreated();
        admin.Attributes.Add(new SysUserAttribute { UserId = admin.Id, AttrKey = AccessHours.Key, AttrValue = AccessHours.AllDay });
        admin.PasswordHash = scope.ServiceProvider.GetRequiredService<IPasswordHasher<SysUser>>().HashPassword(admin, password);
        var permissions = new (string Code, string Name, PermissionType Type)[] {
            ("user:view", "用户列表", PermissionType.Menu), ("user:create", "创建用户（超管）", PermissionType.Button),
            ("user:edit", "修改用户", PermissionType.Button), ("user:delete", "删除用户（超管）", PermissionType.Button),
            ("user:reset-password", "重置密码", PermissionType.Button), ("user:grant", "角色与属性分配（超管）", PermissionType.Button),
            ("role:manage", "角色管理（超管）", PermissionType.Menu)
        }.Select((p, i) => new SysPermission { Id = new Guid($"00000000-0000-0000-0000-{i + 1:000000000000}"), Code = p.Code, Name = p.Name, PermissionType = p.Type }).ToList();
        foreach (var permission in permissions.Where(p => p.PermissionType == PermissionType.Button)) permission.ParentId = permissions[0].Id;
        var reader = new SysRole { Code = RoleIdentity.CodeFor("本人只读"), Name = "本人只读", DataScope = DataScope.Self };
        reader.RolePermissions.Add(new SysRolePermission { RoleId = reader.Id, PermissionId = permissions[0].Id });
        db.Users.Add(admin); db.Permissions.AddRange(permissions); db.Roles.Add(reader);
        await db.SaveChangesAsync();
    }
    // 启动时兼容已有数据；保留角色主键，编码唯一索引继续作为最终约束。
    private static async Task UpgradeExistingAsync(AuthDbContext db)
    {
        await using var tx = await db.Database.BeginTransactionAsync();
        var roles = await db.Roles.ToListAsync();
        var normalized = roles.ToDictionary(r => r.Id, r => RoleIdentity.NormalizeName(r.Name));
        if (roles.GroupBy(r => RoleIdentity.CodeFor(normalized[r.Id])).Any(g => g.Count() > 1))
            throw new InvalidOperationException("现有角色名称重复（忽略前后空格及英文大小写），请先为重复角色设置不同名称。");
        var changed = roles.Where(r => r.Code != RoleIdentity.CodeFor(normalized[r.Id]) || r.Name != normalized[r.Id]).ToArray();
        // 临时编码避免旧编码与另一个角色的新编码相撞；两次保存位于同一事务。
        foreach (var role in changed) role.Code = "MIGRATING_" + Guid.NewGuid().ToString("N");
        if (changed.Length > 0) await db.SaveChangesAsync();
        foreach (var role in changed) { role.Name = normalized[role.Id]; role.Code = RoleIdentity.CodeFor(role.Name); }
        var definitions = await db.AttributeDefinitions.Where(d => d.Code != AccessHours.Key).ToListAsync();
        var attributes = await db.UserAttributes.ToListAsync();
        // 将已有部门、区域标签收录为可编辑定义，保留原值，不截断历史数据。
        var keys = attributes.Where(a => a.AttrKey != AccessHours.Key).Select(a => a.AttrKey)
            .Concat(roles.Where(role => role.DataScope == DataScope.SubjectAttributes).Select(role => role.ScopeAttributeCode))
            .Where(key => key != "").Distinct();
        foreach (var key in keys.Where(key => definitions.All(d => d.Code != key)))
        {
            var definition = new SysAttributeDefinition { Code = key, Name = key == "DepartmentCode" ? "允许部门" : key,
                TargetKey = key, OptionsJson = JsonSerializer.Serialize(attributes.Where(a => a.AttrKey == key).Select(a => a.AttrValue).Distinct().Order().ToArray()) };
            definitions.Add(definition); db.AttributeDefinitions.Add(definition);
        }
        var admins = await db.Users.Where(u => u.IsSuperAdmin).ToListAsync();
        foreach (var admin in admins)
            foreach (var definition in definitions)
                foreach (var value in AttributeManagementService.Options(definition))
                    if (!attributes.Any(a => a.UserId == admin.Id && a.AttrKey == definition.Code && a.AttrValue == value))
                    {
                        db.UserAttributes.Add(new SysUserAttribute { UserId = admin.Id, AttrKey = definition.Code, AttrValue = value });
                        admin.RecordUpdated();
                    }
        await db.SaveChangesAsync();
        await tx.CommitAsync();
    }
}
