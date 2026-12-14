using System.Security.Cryptography;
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
        if (await db.Users.AnyAsync()) return;
        var password = configuration["Bootstrap:Password"];
        if (string.IsNullOrWhiteSpace(password))
        {
            if (!environment.IsDevelopment()) throw new InvalidOperationException("首次运行必须配置 Bootstrap__Password。");
            password = "Aa1!" + Convert.ToHexString(RandomNumberGenerator.GetBytes(12));
            var path = Path.Combine(environment.ContentRootPath, "App_Data", "bootstrap-admin.txt");
            await File.WriteAllTextAsync(path, password);
            services.GetRequiredService<ILoggerFactory>().CreateLogger("Bootstrap").LogWarning("首次管理员密码已保存到 {Path}，登录后请修改密码并删除该文件。", path);
        }
        AuthService.ValidatePassword(password);
        var name = AuthService.ValidateUserName(configuration["Bootstrap:UserName"] ?? "admin");
        var admin = new SysUser { UserName = name, NormalizedUserName = name.ToUpperInvariant(), IsSuperAdmin = true, DepartmentCode = "IT" };
        admin.PasswordHash = scope.ServiceProvider.GetRequiredService<IPasswordHasher<SysUser>>().HashPassword(admin, password);
        var permissions = new (string Code, string Name, PermissionType Type)[] {
            ("user:view", "用户列表", PermissionType.Menu), ("user:create", "创建用户（超管）", PermissionType.Button),
            ("user:edit", "修改用户", PermissionType.Button), ("user:delete", "删除用户（超管）", PermissionType.Button),
            ("user:reset-password", "重置密码", PermissionType.Button), ("user:grant", "角色与属性分配（超管）", PermissionType.Button),
            ("role:manage", "角色管理（超管）", PermissionType.Menu)
        }.Select((p, i) => new SysPermission { Id = new Guid($"00000000-0000-0000-0000-{i + 1:000000000000}"), Code = p.Code, Name = p.Name, PermissionType = p.Type }).ToList();
        foreach (var permission in permissions.Where(p => p.PermissionType == PermissionType.Button)) permission.ParentId = permissions[0].Id;
        var reader = new SysRole { Code = "DEPARTMENT_READER", Name = "本部门只读", DataScope = DataScope.Department };
        reader.RolePermissions.Add(new SysRolePermission { RoleId = reader.Id, PermissionId = permissions[0].Id });
        db.Users.Add(admin); db.Permissions.AddRange(permissions); db.Roles.Add(reader);
        await db.SaveChangesAsync();
    }
}
