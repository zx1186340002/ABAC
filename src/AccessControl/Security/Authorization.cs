using System.Linq.Expressions;
using AccessControl.Data;
using Microsoft.AspNetCore.Authorization;
using Microsoft.Extensions.Options;

namespace AccessControl.Security;

public sealed record PermissionRequirement(string Code) : IAuthorizationRequirement;

public sealed class PermissionPolicyProvider(IOptions<AuthorizationOptions> options) : DefaultAuthorizationPolicyProvider(options)
{
    public override Task<AuthorizationPolicy?> GetPolicyAsync(string name) => name.StartsWith("PERM:", StringComparison.Ordinal)
        ? Task.FromResult<AuthorizationPolicy?>(new AuthorizationPolicyBuilder().RequireAuthenticatedUser()
            .AddRequirements(new PermissionRequirement(name[5..])).Build())
        : base.GetPolicyAsync(name);
}

//对应的处理器
public sealed class PermissionHandler(UserAuthSnapshotService snapshots) : AuthorizationHandler<PermissionRequirement>
{
    protected override async Task HandleRequirementAsync(AuthorizationHandlerContext context, PermissionRequirement requirement)
    {
        var subject = await snapshots.GetAsync(context.User);
        if (subject?.HasPermission(requirement.Code) == true) context.Succeed(requirement);
    }
}

public sealed record UserResourceRequirement(string Permission) : IAuthorizationRequirement;
//作为授权要求


//通过部门约束查找出能够被修改的用户
public static class UserDataScope
    {
    //部门约束！！！
    public static Expression<Func<SysUser, bool>> Filter(UserAuthSnapshot subject, string permission)
        {
            var scopes = subject.Roles.Where(r => r.Permissions.Contains(permission)).Select(r => r.Scope).ToArray();
        //查看当前用户的角色列表，列表进行权限查找最后输出的是范围  
            var all = subject.IsSuperAdmin || scopes.Contains(DataScope.All);
        //这是个枚举类型DataScope
            var department = scopes.Contains(DataScope.Department) && subject.DepartmentCode.Length > 0;
            var self = scopes.Contains(DataScope.Self);
            var departments = scopes.Contains(DataScope.SubjectAttributes) 
            && subject.Attributes.TryGetValue("DepartmentCode", out var allowed)
                ? allowed.ToArray() : [];
        //如果本次操作启用了“按主体属性控制数据范围”，就取出当前操作者被允许访问的部门列表；否则使用空数组。
        return user => all || (department && user.DepartmentCode == subject.DepartmentCode)
                || (self && user.Id == subject.Id) || departments.Contains(user.DepartmentCode);
        /*
            | 条件 | 含义 |
            |---|---|
            | `all` | 操作者可以访问全部用户 |
            | `department && user.DepartmentCode == subject.DepartmentCode` | 已启用本部门范围，而且目标用户与操作者属于同一部门 |
            | `self && user.Id == subject.Id` | 已启用本人范围，而且目标用户就是操作者自己 |
            | `departments.Contains(user.DepartmentCode)` | 目标用户的部门在允许部门列表中 |
         
         */
    }
}

public sealed class UserResourceHandler(UserAuthSnapshotService snapshots) : AuthorizationHandler<UserResourceRequirement, SysUser>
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
        if (subject.Attributes.TryGetValue("AccessUtcHours", out var hours))
        {
            var hour = DateTime.UtcNow.Hour;
            var allowed = hours.Any(value => {
                var parts = value.Split('-');
                return parts.Length == 2 && int.TryParse(parts[0], out var start) && int.TryParse(parts[1], out var end)
                    && start is >= 0 and <= 23 && end is >= 1 and <= 24 && start != end
                    && (start < end ? hour >= start && hour < end : hour >= start || hour < end);
            });
            //如果能获得属性里面有，通过时间的话就进行权限的判断，有这个属性就通过没有就不通过
            if (!allowed && !subject.IsSuperAdmin) return;
        }
        if (UserDataScope.Filter(subject, requirement.Permission) //用当前操作者的数据范围规则检查目标用户，
                                                                  //符合规则就标记授权要求通过。
            .Compile()  // 将表达式转换成可以调用的判断方法
            (resource)) context.Succeed(requirement);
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
        if (!EnvironmentAllowed(subject)) throw new AppException("当前时间不在账号允许访问的 UTC 时段内。");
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

    public async Task<UserAuthSnapshot> RequireSuperAdminAsync(string permission)
    {
        var subject = await RequireAsync(permission);
        if (!subject.IsSuperAdmin) throw new AppException("角色、授权属性和账号创建/删除仅允许超级管理员操作。");
        return subject;
    }

    private static bool EnvironmentAllowed(UserAuthSnapshot subject)
        //检查账号是否处于JWT权限可用时间段  
    {
        if (subject.IsSuperAdmin || !subject.Attributes.TryGetValue("AccessUtcHours", out var hours)) return true;
        var hour = DateTime.UtcNow.Hour;
        return hours.Any(value => {
            var parts = value.Split('-');
            return parts.Length == 2 && int.TryParse(parts[0], out var start) && int.TryParse(parts[1], out var end)
                && start is >= 0 and <= 23 && end is >= 1 and <= 24 && start != end
                && (start < end ? hour >= start && hour < end : hour >= start || hour < end);
        });
    }
}
