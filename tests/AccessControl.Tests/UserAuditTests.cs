using System.Net;
using AccessControl.Components.Pages.SystemManagement.Users;
using AccessControl.Components.Shared;
using AccessControl.Data;
using AccessControl.Security;
using AccessControl.Services;
using Microsoft.AspNetCore.Components;
using Microsoft.AspNetCore.Components.Web;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using static TestLog;

internal static class UserAuditTests
{
    public static async Task RunAsync(string directory)
    {
        await using var app=new TestApp(Path.Combine(directory,"audit"));
        using var admin=await app.Login();
        var system=(await admin.Users.GetAsync(admin.Id)).Audit;
        Check(system.CreatedByUserId is null && system.CreatedByUserName=="系统" && system.CreatedAtUtc is not null,
            "首次初始化管理员由系统创建并记录时间");
        Check(system.CreatedAtUtc==system.UpdatedAtUtc,"新用户创建时间与首次修改时间一致");
        var started=DateTime.UtcNow;
        await admin.Users.CreateAsync("audit_target",TestApp.UserPassword);
        var id=await app.Id("audit_target");
        async Task<UserAudit> Audit()=> (await admin.Users.GetAsync(id)).Audit;
        var created=await Audit();
        Check(created.CreatedByUserId==admin.Id && created.CreatedByUserName=="admin","创建人来自后端当前操作者");
        Check(created.CreatedAtUtc>=started && created.CreatedAtUtc<=DateTime.UtcNow
            && created.CreatedAtUtc==created.UpdatedAtUtc && created.UpdatedByUserId==admin.Id,"创建时自动写入全部审计字段");
        await admin.Users.UpdateAsync(id,true);
        Check(await Audit()==created,"重复保存相同账号状态不更新审计记录");
        await admin.Users.UpdateAsync(id,false);
        var disabled=await Audit();
        Check(disabled.UpdatedAtUtc>created.UpdatedAtUtc && disabled.UpdatedByUserId==admin.Id,"账号状态真正变更更新修改记录");
        Check(disabled.CreatedAtUtc==created.CreatedAtUtc && disabled.CreatedByUserId==created.CreatedByUserId,
            "修改用户不覆盖创建记录");
        await admin.Users.UpdateAsync(id,true);
        var before=await Audit();
        await Reject(()=>admin.Users.ResetPasswordAsync(id,"short"),"非法重置密码被拒绝");
        Check(await Audit()==before,"失败操作不更新审计记录");
        await admin.Users.ResetPasswordAsync(id,"Audit-Reset123!");
        Check(await Audit()==before,"管理员重置密码不更新修改人或修改时间");
        await Reject(()=>admin.Auth.LoginAsync("audit_target","wrong"),"错误登录被拒绝");
        Check(await Audit()==before,"登录失败计数变化不更新审计记录");
        using var target=await app.Login("audit_target","Audit-Reset123!");
        Check(await Audit()==before,"正常登录不更新审计记录");
        await target.Users.ChangeOwnPasswordAsync("Audit-Reset123!","Audit-Changed123!");
        Check(await Audit()==before,"用户修改本人密码不更新审计记录");
        await target.Login("audit_target","Audit-Changed123!");
        var refreshed=await target.Auth.RefreshAsync(target.Pair.RefreshToken);
        Check(refreshed is not null && await Audit()==before,"刷新令牌不更新审计记录");
        await target.Auth.LogoutAllAsync(refreshed!.RefreshToken);
        Check(await Audit()==before,"注销和安全戳变化不更新审计记录");

        await admin.Attributes.SaveDefinitionAsync(null,"审计测试区域",["A","B"],AttributeManagementService.SelfTarget);
        var def=(await admin.Attributes.DefinitionsAsync()).Single();
        AttributeInput[] Values(string value)=>[new(AccessHours.Key,AccessHours.AllDay),new(def.Code,value)];
        await admin.Attributes.SaveAsync(id,Values("A"));
        var assigned=await Audit();
        Check(assigned.UpdatedAtUtc>before.UpdatedAtUtc && assigned.UpdatedByUserId==admin.Id,"分配属性更新审计记录");
        await admin.Attributes.SaveAsync(id,Values("A"));
        Check(await Audit()==assigned,"重复保存相同属性不更新审计记录");
        await Reject(()=>admin.Attributes.SaveAsync(id,Values("INVALID")),"无效属性拒绝保存");
        Check(await Audit()==assigned,"失败属性保存不更新审计记录");

        var permissions=await admin.Roles.PermissionsAsync();
        Guid P(string code)=>permissions.Single(p=>p.Code==code).Id;
        await admin.Roles.SaveAsync(null,"审计查看",DataScope.All,true,[P("user:view")]);
        var role=(await admin.Roles.ListAsync()).Single(r=>r.Name=="审计查看");
        await admin.Users.SetGrantsAsync(id,[role.Id],Values("A"));
        var granted=await Audit();
        Check(granted.UpdatedAtUtc>assigned.UpdatedAtUtc,"角色分配更新修改时间");
        await admin.Users.SetGrantsAsync(id,[role.Id],Values("A"));
        Check(await Audit()==granted,"重复分配相同角色和属性不更新修改时间");
        await admin.Roles.SaveAsync(role.Id,role.Name,DataScope.All,true,[P("user:view"),P("user:edit")]);
        Check(await Audit()==granted,"角色定义变更仅撤销会话，不冒充用户资料修改");
        await admin.Roles.DeleteAsync(role.Id);
        Check((await Audit()).UpdatedAtUtc>granted.UpdatedAtUtc,"删除角色导致用户角色分配变化时记录操作者");

        await admin.Users.CreateAsync("audit_operator",TestApp.UserPassword);
        var opId=await app.Id("audit_operator");
        await admin.Roles.SaveAsync(null,"审计属性管理员",DataScope.All,true,[P("user:view"),P("attribute:manage")]);
        var manager=(await admin.Roles.ListAsync()).Single(r=>r.Name=="审计属性管理员");
        await admin.Users.SetGrantsAsync(opId,[manager.Id],[new(AccessHours.Key,AccessHours.AllDay)]);
        using var op=await app.Login("audit_operator");
        await op.Attributes.SaveAsync(id,Values("B"));
        var edited=await Audit();
        Check(edited.UpdatedByUserId==opId && edited.UpdatedByUserName=="audit_operator","记录真实属性修改者，不固定写为管理员");
        // Exercise persisted name history independently of the live user's display name.
        await using(var db=await app.Factory.CreateDbContextAsync())
        {
            var actor=await db.Users.SingleAsync(u=>u.Id==opId);
            actor.UserName="audit_renamed";actor.NormalizedUserName="AUDIT_RENAMED";await db.SaveChangesAsync();
        }
        Check((await Audit()).UpdatedByUserName=="audit_operator","操作者改名不覆盖当时保存的名称");
        await admin.Users.DeleteAsync(opId);
        Check(await Audit()==edited,"删除操作者不删除目标用户，也不丢失审计ID和名称");
        await admin.Attributes.SaveDefinitionAsync(def.Id,def.Name,["A"],AttributeManagementService.SelfTarget,true);
        var removed=await Audit();
        Check(removed.UpdatedByUserId==admin.Id && removed.UpdatedAtUtc>edited.UpdatedAtUtc,"定义删除选项同步移除用户属性时记录修改者");
        await admin.Attributes.SaveAsync(id,Values("A"));
        var beforeDelete=await Audit();
        await admin.Attributes.DeleteDefinitionAsync(def.Id);
        Check((await Audit()).UpdatedAtUtc>beforeDelete.UpdatedAtUtc,"删除属性定义同步删除分配时更新审计记录");
        Check((await Audit()).CreatedAtUtc==created.CreatedAtUtc,"多次属性和角色修改始终保留原创建时间");

        using var services=new ServiceCollection().AddLogging().BuildServiceProvider();
        await using var renderer=new HtmlRenderer(services,services.GetRequiredService<ILoggerFactory>());
        await renderer.Dispatcher.InvokeAsync(async()=>{
            async Task<string> Render(UserAudit audit)
            {
                var root=await renderer.RenderComponentAsync<UserAuditView>(ParameterView.FromDictionary(new Dictionary<string,object?>{["Audit"]=audit}));
                return WebUtility.HtmlDecode(root.ToHtmlString());
            }
            var html=await Render(new(admin.Id,"创建者",new DateTime(2026,12,18,0,0,0,DateTimeKind.Utc),
                opId,"修改者",new DateTime(2026,12,18,1,0,0,DateTimeKind.Utc)));
            Check(html.Contains("2026-12-18 08:00:00") && html.Contains("2026-12-18 09:00:00"),"审计时间统一按北京时间显示");
            Check(html.Contains("创建者") && html.Contains("修改者") && !html.Contains("<input") && !html.Contains("<select"),
                "系统记录仅以文字展示，不提供人工编辑控件");
            Check((await Render(new(null,null,null,null,null,null))).Contains("历史记录未知"),"历史缺失审计记录显示未知");
        });
    }
}

