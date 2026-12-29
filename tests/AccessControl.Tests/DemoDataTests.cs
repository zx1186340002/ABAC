using AccessControl.Data;
using AccessControl.Security;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using static TestLog;

internal static class DemoDataTests
{
    public static async Task RunAsync(string directory)
    {
        var folder=Path.Combine(directory,"seed-check");
        await using var app=new TestApp(folder);
        using(var admin=await app.Login()) Check((await admin.Users.ListAsync()).Total==1,"独立种子库初始只有管理员");
        var dbPath=Path.Combine(folder,"auth.db");
        var output=Path.Combine(folder,"manual");
        await ManualTestData.SeedAsync(dbPath,output);
        await ManualTestData.SeedAsync(dbPath,output);
        await using var db=await app.Factory.CreateDbContextAsync();
        Check(await db.Users.CountAsync(u=>u.UserName.StartsWith("qa_"))==8,"测试数据重复导入不重复创建账号");
        Check(await db.Roles.CountAsync(r=>r.Name.StartsWith("测试用例："))==3,"种子包含三类角色");
        Check(await db.Users.CountAsync(u=>u.IsSuperAdmin)==1,"测试账号没有额外超级管理员");
        Check((await db.Users.SingleAsync(u=>u.UserName=="qa_disabled")).IsEnabled==false,"禁用样例正确");
        Check(await db.UserAttributes.AnyAsync(a=>a.User.UserName=="qa_office_hours" && a.AttrKey==AccessHours.Key && a.AttrValue=="08:00-17:00"),"办公时段样例正确");
        Check(!await db.UserAttributes.AnyAsync(a=>a.User.UserName=="qa_no_attribute" && a.AttrKey=="QA_REGION"),"缺失主体属性样例正确");
        Check(File.Exists(Path.Combine(output,"before-seed.db")) && File.Exists(Path.Combine(output,"accounts.txt")),"备份、凭据与清单持久保存");
        // Existing admin credentials were not replaced.
        var adminUser=await db.Users.SingleAsync(u=>u.UserName=="admin");
        Check(new PasswordHasher<SysUser>().VerifyHashedPassword(adminUser,adminUser.PasswordHash,TestApp.Password)!=PasswordVerificationResult.Failed,"导入未覆盖已有管理员密码");
    }
}

