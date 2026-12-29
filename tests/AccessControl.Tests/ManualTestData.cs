using System.Security.Cryptography;
using System.Text.Json;
using AccessControl.Data;
using AccessControl.Security;
using AccessControl.Services;
using Microsoft.AspNetCore.Identity;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;

internal static class ManualTestData
{
    public const string Prefix="qa_";
    public static readonly string[] Names=["qa_all","qa_east","qa_west","qa_no_attribute","qa_no_permission","qa_disabled","qa_office_hours","qa_attribute_admin"];
    public static async Task SeedAsync(string path,string output)
    {
        if(!File.Exists(path)) throw new InvalidOperationException("目标数据库不存在；请先正常启动应用完成迁移。");
        Directory.CreateDirectory(output);
        var builder=new DbContextOptionsBuilder<AuthDbContext>().UseSqlite($"Data Source={path};Foreign Keys=True;Default Timeout=30");
        await using var db=new AuthDbContext(builder.Options);
        if((await db.Database.GetPendingMigrationsAsync()).Any()) throw new InvalidOperationException("数据库存在未执行迁移，请先启动应用完成迁移再导入。");
        var manifestPath=Path.Combine(output,"seed-manifest.json");
        if(File.Exists(manifestPath))
        {
            var manifest=JsonSerializer.Deserialize<Manifest>(await File.ReadAllTextAsync(manifestPath))!;
            if(manifest.Database!=path) throw new InvalidOperationException("清单属于另一数据库。");
            if(manifest.UserIds.Length==Names.Length && await db.Users.CountAsync(u=>manifest.UserIds.Contains(u.Id))==Names.Length)
            {Console.WriteLine("测试数据已存在，未覆盖账号或密码。");return;}
            throw new InvalidOperationException("测试数据与清单不一致，请人工处理；不会自动覆盖。");
        }
        if(await db.Users.AnyAsync(u=>u.NormalizedUserName.StartsWith("QA_")) ||
            await db.Roles.AnyAsync(r=>r.Name.StartsWith("测试用例：")) ||
            await db.AttributeDefinitions.AnyAsync(d=>d.Code=="QA_REGION"))
            throw new InvalidOperationException("QA 名称已有占用，停止导入以避免覆盖。");
        // Online SQLite backup includes committed WAL data.
        var backup=Path.Combine(output,"before-seed.db");
        if(File.Exists(backup)) throw new InvalidOperationException("备份已存在，请选择新输出目录。");
        using(var source=new SqliteConnection($"Data Source={path}"))
        using(var destination=new SqliteConnection($"Data Source={backup}"))
        {source.Open();destination.Open();source.BackupDatabase(destination);}
        var password="QaTest-"+Convert.ToHexString(RandomNumberGenerator.GetBytes(12))+"!";
        var permissions=await db.Permissions.ToDictionaryAsync(p=>p.Code,p=>p.Id);
        await using var tx=await db.Database.BeginTransactionAsync();
        var definition=new SysAttributeDefinition{Code="QA_REGION",Name="测试用例：区域",OptionsJson="[\"华东\",\"华西\"]",TargetKey="QA_REGION"};
        db.AttributeDefinitions.Add(definition);
        SysRole Role(string name,DataScope scope,params string[] codes)
        {
            var role=new SysRole{Name="测试用例："+name,Code=RoleIdentity.CodeFor("测试用例："+name),DataScope=scope,ScopeAttributeCode=scope==DataScope.SubjectAttributes?definition.Code:""};
            role.RolePermissions.AddRange(codes.Select(c=>new SysRolePermission{RoleId=role.Id,PermissionId=permissions[c]}));
            db.Roles.Add(role);return role;
        }
        var all=Role("全部查看",DataScope.All,"user:view");
        var scoped=Role("按区域管理",DataScope.SubjectAttributes,"user:view","user:edit");
        var manager=Role("属性管理员",DataScope.All,"user:view","attribute:manage");
        var users=new List<SysUser>();
        var hasher=new PasswordHasher<SysUser>();
        foreach(var name in Names)
        {
            var user=new SysUser{UserName=name,NormalizedUserName=name.ToUpperInvariant(),IsEnabled=name!="qa_disabled"};
            user.RecordCreated();
            user.PasswordHash=hasher.HashPassword(user,password);
            user.Attributes.Add(new(){UserId=user.Id,AttrKey=AccessHours.Key,AttrValue=name=="qa_office_hours"?"08:00-17:00":AccessHours.AllDay});
            if(name!="qa_no_attribute")user.Attributes.Add(new(){UserId=user.Id,AttrKey=definition.Code,AttrValue=name=="qa_west"?"华西":"华东"});
            var role=name switch{"qa_no_permission"=>null,"qa_all"=>all,"qa_attribute_admin"=>manager,_=>scoped};
            if(role is not null)user.UserRoles.Add(new(){UserId=user.Id,RoleId=role.Id});
            db.Users.Add(user);users.Add(user);
        }
        // Super administrators retain all values for every new definition.
        var admins=await db.Users.Where(u=>u.IsSuperAdmin).ToListAsync();
        foreach(var admin in admins) admin.RecordUpdated();
        var added=new List<SysUserAttribute>();
        foreach(var id in admins.Select(u=>u.Id))
            foreach(var value in new[]{"华东","华西"}) added.Add(new(){UserId=id,AttrKey=definition.Code,AttrValue=value});
        db.UserAttributes.AddRange(added);
        await db.SaveChangesAsync();await tx.CommitAsync();
        await File.WriteAllTextAsync(manifestPath,JsonSerializer.Serialize(new Manifest(path,users.Select(u=>u.Id).ToArray(),
            [all.Id,scoped.Id,manager.Id],definition.Id,added.Select(a=>a.Id).ToArray()),new JsonSerializerOptions{WriteIndented=true}));
        await File.WriteAllTextAsync(Path.Combine(output,"accounts.txt"),
            $"数据库：{path}\n测试账号：{string.Join(", ",Names)}\n共同随机初始密码：{password}\n\n仅用于本机测试。删除这些账号可从用户管理中操作；实体ID见 seed-manifest.json。\n");
        Console.WriteLine($"已导入 {users.Count} 个测试账号、3 个角色、1 个属性。凭据：{Path.Combine(output,"accounts.txt")}");
    }
    public sealed record Manifest(string Database,Guid[] UserIds,Guid[] RoleIds,Guid DefinitionId,Guid[] AdminAttributeIds);
}

