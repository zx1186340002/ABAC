using AccessControl.Data;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;
using static TestLog;

internal static class MigrationTests
{
    public static async Task RunAsync(string directory)
    {
        var options=new DbContextOptionsBuilder<AuthDbContext>().UseSqlite($"Data Source={Path.Combine(directory,"upgrade.db")};Foreign Keys=True").Options;
        await using var db=new AuthDbContext(options);
        var migrator=db.GetService<IMigrator>();
        await migrator.MigrateAsync("20261218090000_AttributeValueLists");
        await db.Database.ExecuteSqlRawAsync("""
            INSERT INTO SysUser(Id,UserName,NormalizedUserName,PasswordHash,SecurityStamp,IsEnabled,IsSuperAdmin,DepartmentCode,FailedLoginCount)
            VALUES('11111111-1111-1111-1111-111111111111','legacy','LEGACY','hash','old',1,0,'old-dept',0);
            INSERT INTO SysUserAttribute(Id,UserId,AttrKey,AttrValue)
            VALUES('22222222-2222-2222-2222-222222222222','11111111-1111-1111-1111-111111111111','AccessUtcHours','08:00-17:00');
            """);
        await db.Database.MigrateAsync();
        Check(!(await db.Database.GetPendingMigrationsAsync()).Any(),"旧版本数据库可升级到最新迁移");
        var user=await db.Users.Include(u=>u.Attributes).SingleAsync();
        Check(user.SecurityStamp!="old" && user.UserName=="legacy","迁移保留用户并轮换安全戳");
        Check(user.Attributes.Single().AttrValue=="08:00-17:00","迁移不覆盖原访问时段");
        Check(user.CreatedAtUtc is null && user.CreatedByUserId is null && user.CreatedByUserName is null
            && user.UpdatedAtUtc is null && user.UpdatedByUserId is null && user.UpdatedByUserName is null,
            "迁移保留未知审计历史为空，不伪造创建人或创建时间");
        Check(!db.Database.HasPendingModelChanges(),"EF当前模型与迁移快照一致");
        await migrator.MigrateAsync("20261218130000_UserAuditFields");
        var triggerCount = await db.Database.SqlQueryRaw<int>(
            "SELECT count(*) AS Value FROM sqlite_master WHERE type = 'trigger' AND name LIKE 'TR_%Attribute%'").SingleAsync();
        Check(triggerCount == 0, "属性约束迁移回退正确删除触发器");
        await db.Database.MigrateAsync();
        Check(!(await db.Database.GetPendingMigrationsAsync()).Any(), "属性约束迁移回退后可重新升级");
        Check(await db.UserAttributes.AnyAsync(a => a.AttrValue == "08:00-17:00"), "迁移回退及重新升级保留原用户属性");
    }
}

