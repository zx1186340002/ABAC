using System.Security.Cryptography;
using System.Text.Json;
using AccessControl.Services;
using AccessControl.Security;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;

namespace AccessControl.Data;

// 由演示启动脚本显式启用，普通启动和生产环境不导入测试账号。
public static class DemoDataInitializer
{
    public const string AttributeCode = "DemoCanEditIT";
    public static async Task InitializeAsync(IServiceProvider services, IConfiguration configuration, IWebHostEnvironment environment)
    {
        if (!environment.IsDevelopment() || !configuration.GetValue<bool>("Demo:Enabled")) return;
        using var scope = services.CreateScope();
        await using var db = await scope.ServiceProvider.GetRequiredService<IDbContextFactory<AuthDbContext>>().CreateDbContextAsync();
        await using var tx = await db.Database.BeginTransactionAsync();
        var samples = new (string Name, string Department, string? Role, bool Allowed)[] {
            ("demo_allowed", "TEST_IT", "DEMO_WRITER", true),
            ("demo_denied", "TEST_IT", "DEMO_WRITER", false),
            ("demo_reader", "TEST_IT", "DEMO_READER", true),
            ("demo_department", "TEST_HR", "DEMO_DEPARTMENT", true),
            ("demo_attribute_admin", "TEST_IT", "DEMO_ATTRIBUTE_ADMIN", false),
            ("demo_it_target", "TEST_IT", null, false),
            ("demo_hr_target", "TEST_HR", null, false)
        };
        var names = samples.Select(s => s.Name.ToUpperInvariant()).ToArray();
        var existing = await db.Users.CountAsync(u => names.Contains(u.NormalizedUserName));
        if (existing == samples.Length && await db.AttributeDefinitions.AnyAsync(d => d.Code == AttributeCode)) return;
        if (existing > 0 || await db.AttributeDefinitions.AnyAsync(d => d.Code == AttributeCode)
            || await db.UserAttributes.AnyAsync(a => a.AttrKey == AttributeCode) || await db.Roles.AnyAsync(r => r.Name.StartsWith("演示：")))
            throw new InvalidOperationException("演示数据名称发生冲突，请使用独立的演示数据库。");

        var password = configuration["Demo:Password"];
        if (string.IsNullOrWhiteSpace(password))
        {
            password = "Aa1!" + Convert.ToHexString(RandomNumberGenerator.GetBytes(12));
            await File.WriteAllTextAsync(Path.Combine(environment.ContentRootPath, "App_Data", "demo-users.txt"),
                $"演示账号：{string.Join(", ", samples.Select(s => s.Name))}\n共同初始密码：{password}\n");
        }
        AuthService.ValidatePassword(password);
        var permissions = await db.Permissions.ToDictionaryAsync(p => p.Code, p => p.Id);
        SysRole Role(string name, DataScope dataScope, params string[] codes)
        {
            var role = new SysRole { Code = RoleIdentity.CodeFor(name), Name = name, DataScope = dataScope, ScopeAttributeCode = dataScope == DataScope.SubjectAttributes ? "DepartmentCode" : "" };
            role.RolePermissions.AddRange(codes.Select(c => new SysRolePermission { RoleId = role.Id, PermissionId = permissions[c] }));
            db.Roles.Add(role); return role;
        }
        var roles = new Dictionary<string, SysRole> {
            ["DEMO_WRITER"] = Role( "演示：测试部门编辑", DataScope.SubjectAttributes, "user:view", "user:edit"),
            ["DEMO_READER"] = Role( "演示：测试部门只读", DataScope.SubjectAttributes, "user:view"),
            ["DEMO_DEPARTMENT"] = Role( "演示：按部门属性编辑", DataScope.SubjectAttributes, "user:view", "user:edit"),
            ["DEMO_ATTRIBUTE_ADMIN"] = Role( "演示：查看与维护属性", DataScope.All, "user:view", "attribute:manage")
        };
        // 编辑角色通过资格属性控制范围：有“允许”值时通过，无值时拒绝。
        roles["DEMO_WRITER"].ScopeAttributeCode = AttributeCode;
        db.AttributeDefinitions.Add(new SysAttributeDefinition { Code = AttributeCode, Name = "演示：用户管理资格",
            OptionsJson = JsonSerializer.Serialize(new[] { "允许" }) });
        var systemAdmins = await db.Users.Where(u => u.IsSuperAdmin).ToListAsync();
        foreach (var admin in systemAdmins) admin.RecordUpdated();
        db.UserAttributes.AddRange(systemAdmins
            .Select(u => new SysUserAttribute { UserId = u.Id, AttrKey = AttributeCode, AttrValue = "允许" }));
        var departmentDefinition = await db.AttributeDefinitions.SingleOrDefaultAsync(d => d.Code == "DepartmentCode");
        if (departmentDefinition is null)
        {
            departmentDefinition = new SysAttributeDefinition { Code = "DepartmentCode", Name = "允许部门", TargetKey = "DepartmentCode" };
            db.AttributeDefinitions.Add(departmentDefinition);
        }
        var departmentValues = AttributeManagementService.Options(departmentDefinition).Concat(new[] { "TEST_IT", "TEST_HR" }).Distinct().ToArray();
        if (departmentValues.Length > AttributeManagementService.MaxValues) throw new InvalidOperationException("演示部门超过 8 个，请使用独立演示数据库。");
        departmentDefinition.OptionsJson = JsonSerializer.Serialize(departmentValues);
        var admins = await db.Users.Where(u => u.IsSuperAdmin).Select(u => u.Id).ToArrayAsync();
        var assigned = await db.UserAttributes.Where(a => a.AttrKey == "DepartmentCode").ToListAsync();
        foreach (var admin in admins)
            foreach (var value in departmentValues)
                if (!assigned.Any(a => a.UserId == admin && a.AttrValue == value)) db.UserAttributes.Add(new() { UserId = admin, AttrKey = "DepartmentCode", AttrValue = value });
        var hasher = services.GetRequiredService<IPasswordHasher<SysUser>>();
        foreach (var sample in samples)
        {
            var user = new SysUser { UserName = sample.Name, NormalizedUserName = sample.Name.ToUpperInvariant() };
            user.RecordCreated();
            user.PasswordHash = hasher.HashPassword(user, password);
            user.Attributes.Add(new() { UserId = user.Id, AttrKey = AccessHours.Key, AttrValue = AccessHours.AllDay });
            foreach (var department in sample.Role is null or "DEMO_DEPARTMENT" ? new[] { sample.Department } : new[] { "TEST_IT", "TEST_HR" }) user.Attributes.Add(new() { UserId = user.Id, AttrKey = "DepartmentCode", AttrValue = department });
            if (sample.Allowed) user.Attributes.Add(new() { UserId = user.Id, AttrKey = AttributeCode, AttrValue = "允许" });
            if (sample.Role is not null) user.UserRoles.Add(new() { UserId = user.Id, RoleId = roles[sample.Role].Id });
            db.Users.Add(user);
        }
        await db.SaveChangesAsync(); await tx.CommitAsync();
    }
}
