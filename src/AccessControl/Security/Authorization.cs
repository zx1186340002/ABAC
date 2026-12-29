using System.Linq.Expressions;
using AccessControl.Data;
using Microsoft.AspNetCore.Authorization;
using Microsoft.Extensions.Options;
using Microsoft.EntityFrameworkCore;

namespace AccessControl.Security;
/*
 如果以后添加了新的属性需要添加权限的话直接为
PERM:xxxxx，然后检测的时候就是基于当前用户快照角色里面是否有个权利和这个对应去做检测

 
 
 
 */







public sealed record PermissionRequirement(string Code) : IAuthorizationRequirement;
//这个里面传递进来的就是里面user:view等
public sealed record SessionRequirement(bool SuperAdmin = false) : IAuthorizationRequirement;
public sealed record UserActionRequirement(string Action) : IAuthorizationRequirement;

/*
 [Authorize(Policy = "SESSION:valid")]
                  │ 策略名称
                  ▼
PermissionPolicyProvider.GetPolicyAsync("SESSION:valid")
                  │ 在方法里按字符串匹配
                  ▼
         new SessionRequirement()
                  │ 按 Requirement 类型匹配
                  ▼
AuthorizationHandler<SessionRequirement>
                  │
                  ▼
SessionHandler.HandleRequirementAsync(...)
 
 */

//SetPrincipal是这个给里面Blazor赋值让Provider授权处理器能读取到里面的消息 
/*
 多个 IAuthorizationHandler 可以共同参与授权检查；
多个 IAuthorizationPolicyProvider 则不会被框架自动逐个调只会使用注册进去的时候最后注册进去的。
 */
public sealed class PermissionPolicyProvider(IOptions<AuthorizationOptions> options) : DefaultAuthorizationPolicyProvider(options)
{
    public override Task<AuthorizationPolicy?> GetPolicyAsync(string name)
    {
        var policy = new AuthorizationPolicyBuilder().RequireAuthenticatedUser(); 
        //创建一个授权策略构建器，并添加“用户必须已通过身份认证”的要求。
        if (name.StartsWith("PERM:", StringComparison.Ordinal))
            //检测属性约束和角色约束  
            //识别以 PERM: 开头的策略名称，取出后面的权限编码，并加入对应的授权要求。StringComparison.Ordinal区分大小写。
            policy.AddRequirements(new PermissionRequirement(name[5..]));
        //这一步就创建了要匹配PermissionRequirement的类型
        else if (name.StartsWith("ADMIN:", StringComparison.Ordinal))
            //识别以 ADMIN: 开头的策略名称，取出后面的权限编码，并加入对应的授权要求。
            //并加入对应的授权要求。StringComparison.Ordinal区分大小写。
            policy.AddRequirements(new SessionRequirement(true), new PermissionRequirement(name[6..]));
        //表示连续要触发两个Handle，只有都通过才能算通过  
        else if (name == "SESSION:valid") policy.AddRequirements(new SessionRequirement());
        /*
            这一步是创建了SessionRequirement类型的请求权限
        */
        else if (name.StartsWith("USER:", StringComparison.Ordinal)) policy.AddRequirements(new UserActionRequirement(name[5..]));
        else return base.GetPolicyAsync(name);// 调用父类的 GetPolicyAsync 方法，让框架按默认方式查找这个策略
        return Task.FromResult<AuthorizationPolicy?>(policy.Build());//把构建好的授权策略，包装成一个已经完成的 Task，以符合方法的返回类型
    }
    //这一步结束后是这个摸样的
  /*
   * 返回的：
   policy.Requirements
        ├── 内置的“必须已认证”要求
        └── PermissionRequirement
                     Code = "user:view"
        */
}



//检查会话和访问时段，这个地方通过AuthorizationHandler<SessionRequirement>
//中的SessionRequirement作为处理器直接映射
public sealed class SessionHandler(UserAuthSnapshotService snapshots) : AuthorizationHandler<SessionRequirement>
{
    //SessionRequirement
//      └── SuperAdmin：false
    protected override async Task HandleRequirementAsync(AuthorizationHandlerContext context, SessionRequirement requirement)
    {
        //这个context就是 
        /*
         AuthorizationHandlerContext
            ├── User
            │   └── 上面 AuthenticationState.User 中的 ClaimsPrincipal
            │
            ├── Requirements
            │   ├── DenyAnonymousAuthorizationRequirement
            │   │   └── RequireAuthenticatedUser() 添加的内置要求
            │   └── SessionRequirement
            │       └── SuperAdmin：false
            │
            ├── Resource：null
            │   └── 你当前的 AuthorizeRouteView 没有指定 Resource
            │
            ├── PendingRequirements
            │   └── 尚未标记通过的要求，初始包含上述两项
            │
            ├── HasSucceeded：是否整体通过
            └── HasFailed：是否被明确标记失败
         */
        var subject = await snapshots.GetAsync(context.User);
        if (subject is not null && AccessHours.Allows(subject) && (!requirement.SuperAdmin || subject.IsSuperAdmin))
            context.Succeed(requirement);
        //当前这个 requirement 已经满足，可以从“尚未通过的要求”中移除。
    }
}

// Resource 只传用户 ID；目标状态与属性始终由服务器读取，不信任页面提交的权限标志。
public sealed class UserActionHandler(UserAuthSnapshotService snapshots, IDbContextFactory<AuthDbContext> factory,
    AttributeRules rules) : AuthorizationHandler<UserActionRequirement, Guid>
{
    protected override async Task HandleRequirementAsync(AuthorizationHandlerContext context, UserActionRequirement requirement, Guid id)
    {
        var subject = await snapshots.GetAsync(context.User);
        if (subject is null || !AccessHours.Allows(subject)) return;
        await using var db = await factory.CreateDbContextAsync();
        var target = await db.Users.AsNoTracking().Include(u => u.Attributes).SingleOrDefaultAsync(u => u.Id == id);
        if (target is null || (target.IsSuperAdmin && !subject.IsSuperAdmin)) return;
        var permission = requirement.Action switch {
            "edit-attributes" when id != subject.Id && subject.HasPermission("attribute:manage") => "user:view",
            "edit-grants" when id != subject.Id && subject.IsSuperAdmin && subject.HasPermission("attribute:manage") => "user:grant",
            "edit-status" when id != subject.Id => "user:edit",
            "reset-password" when subject.IsSuperAdmin || (id != subject.Id && !await db.UserRoles.AnyAsync(r => r.UserId == id)) => "user:reset-password",
            "delete" when id != subject.Id && !target.IsSuperAdmin && subject.IsSuperAdmin => "user:delete",
            _ => null
        };
        if (permission is not null && subject.HasPermission(permission)
            && (await rules.DataScopeAsync(subject, permission)).Compile()(target))
            context.Succeed(requirement);
    }
}

//返回PermissionRequirement类型，所以也是直接调用这个Handle的  
//参数 context 是框架创建的本次授权上下文，requirement 就是你添加到策略中的那个要求对象
public sealed class PermissionHandler(UserAuthSnapshotService snapshots) : AuthorizationHandler<PermissionRequirement>
{
    protected override async Task HandleRequirementAsync(AuthorizationHandlerContext context, PermissionRequirement requirement)
    {
        var subject = await snapshots.GetAsync(context.User);
        if (subject?.HasPermission(requirement.Code) == true && AccessHours.Allows(subject))    
            //通过调用用户角色里面的权利检测是否有这个权利
            context.Succeed(requirement);
    }
}

public sealed record UserResourceRequirement(string Permission) : IAuthorizationRequirement;
//作为授权要求


//通过部门约束查找出能够被修改的用户
public static class UserDataScope
{
    // 基础范围；可配置属性范围由 AttributeRules.DataScopeAsync 合并。
    public static Expression<Func<SysUser, bool>> Filter(UserAuthSnapshot subject, string permission)
    {
        var scopes = subject.Roles.Where(r => r.Permissions.Contains(permission)).Select(r => r.Scope).ToArray();
        var all = subject.IsSuperAdmin || scopes.Contains(DataScope.All);
        var self = scopes.Contains(DataScope.Self);
        return user => all || (self && user.Id == subject.Id);
    }
}

public sealed class UserResourceHandler(UserAuthSnapshotService snapshots, AttributeRules rules) : AuthorizationHandler<UserResourceRequirement, SysUser>
{
    //被谁调用主要看AuthorizationHandler<UserResourceRequirement, SysUser>这个里面的参数
    protected override async Task HandleRequirementAsync(
        AuthorizationHandlerContext context,   //本次授权检查的上下文
        UserResourceRequirement requirement,    //需要满足的授权要求
        SysUser resource ) // 被操作的目标用户   
    {
        /*
         | 你传入的值 | 放到 `context` 的位置 |
        |---|---|
        | `current.Principal` | `context.User` |
        | `resource` | `context.Resource` |
        | `new UserResourceRequirement(permission)` | `context.Requirements` 集合中 |*/
        var subject = await snapshots.GetAsync(context.User);
        if (subject?.HasPermission(requirement.Permission) != true) return;
        //如果当前操作者的权限快照为空，或者没有本次操作的权限，就结束当前处理方法
        if (!AccessHours.Allows(subject)) return;
        if ((await rules.DataScopeAsync(subject, requirement.Permission)).Compile()(resource)) context.Succeed(requirement);
    }
}

public sealed class AppAuthorizer(CurrentUserContext current, UserAuthSnapshotService snapshots, IAuthorizationService authorization)
{
    //通过用户快照检查用户里面是否拥有Permission的权限  
    public async Task<UserAuthSnapshot> RequireAsync(string permission)
    {
        var subject = await snapshots.GetAsync(current.Principal) ?? throw new AppException("登录已失效，请重新登录。");
        //返回的是UserAuthSnapshot
        var result = await authorization.AuthorizeAsync(current.Principal, null, $"PERM:{permission}");
        //检查当前用户是否满足指定的权限策略，并返回授权结果
        if (!result.Succeeded) throw new AppException("没有此操作权限。");
        if (!AccessHours.Allows(subject)) throw new AppException("当前时间不在账号允许访问的北京时间时段内。");
        return subject;
    }

    public async Task RequireResourceAsync(string permission, SysUser resource)
    {
        var result = await authorization.AuthorizeAsync(current.Principal, resource, new UserResourceRequirement(permission));
        //把你传入的身份、目标对象和授权要求交给已注册的授权处理器检查，然后汇总检查结果。
        //<UserResourceRequirement, SysUser>就是调用了这个类型的Handler处理器  
        //执行ABAC操作

        if (!result.Succeeded) throw new AppException("目标用户不在允许的数据范围内。");
    }

    public async Task RequireUserActionAsync(string action, Guid id)
    {
        if (!(await authorization.AuthorizeAsync(current.Principal, id, $"USER:{action}")).Succeeded)
            throw new AppException("没有修改该用户的权限；本人授权或目标数据范围不允许此操作。");
    }

    public async Task<UserAuthSnapshot> RequireSuperAdminAsync(string permission)
    {
        var subject = await RequireAsync(permission);
        if (!subject.IsSuperAdmin) throw new AppException("角色、授权属性和账号创建/删除仅允许超级管理员操作。");
        return subject;
    }

}
