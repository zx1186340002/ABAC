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

public sealed class PermissionHandler(UserAuthSnapshotService snapshots) : AuthorizationHandler<PermissionRequirement>
{
    protected override async Task HandleRequirementAsync(AuthorizationHandlerContext context, PermissionRequirement requirement)
    {
        var subject = await snapshots.GetAsync(context.User);
        if (subject?.HasPermission(requirement.Code) == true) context.Succeed(requirement);
    }
}

public sealed record UserResourceRequirement(string Permission) : IAuthorizationRequirement;

// Resource attributes belong to SysUser here. A future Job handler can use Job.SceneCode, etc.
// Query and write checks use the SAME expression to avoid inconsistent ABAC decisions.
public static class UserDataScope
{
    public static Expression<Func<SysUser, bool>> Filter(UserAuthSnapshot subject, string permission)
    {
        var scopes = subject.Roles.Where(r => r.Permissions.Contains(permission)).Select(r => r.Scope).ToArray();
        var all = subject.IsSuperAdmin || scopes.Contains(DataScope.All);
        var department = scopes.Contains(DataScope.Department) && subject.DepartmentCode.Length > 0;
        var self = scopes.Contains(DataScope.Self);
        var departments = scopes.Contains(DataScope.SubjectAttributes) && subject.Attributes.TryGetValue("DepartmentCode", out var allowed)
            ? allowed.ToArray() : [];
        return user => all || (department && user.DepartmentCode == subject.DepartmentCode)
            || (self && user.Id == subject.Id) || departments.Contains(user.DepartmentCode);
    }
}

public sealed class UserResourceHandler(UserAuthSnapshotService snapshots) : AuthorizationHandler<UserResourceRequirement, SysUser>
{
    protected override async Task HandleRequirementAsync(AuthorizationHandlerContext context, UserResourceRequirement requirement, SysUser resource)
    {
        var subject = await snapshots.GetAsync(context.User);
        if (subject?.HasPermission(requirement.Permission) != true) return;
        // Optional environment rule, evaluated using SERVER UTC. Missing attribute means unrestricted.
        // Invalid configured values fail closed. End is exclusive; overnight intervals are supported.
        if (subject.Attributes.TryGetValue("AccessUtcHours", out var hours))
        {
            var hour = DateTime.UtcNow.Hour;
            var allowed = hours.Any(value => {
                var parts = value.Split('-');
                return parts.Length == 2 && int.TryParse(parts[0], out var start) && int.TryParse(parts[1], out var end)
                    && start is >= 0 and <= 23 && end is >= 1 and <= 24 && start != end
                    && (start < end ? hour >= start && hour < end : hour >= start || hour < end);
            });
            if (!allowed && !subject.IsSuperAdmin) return;
        }
        if (UserDataScope.Filter(subject, requirement.Permission).Compile()(resource)) context.Succeed(requirement);
    }
}

public sealed class AppAuthorizer(CurrentUserContext current, UserAuthSnapshotService snapshots, IAuthorizationService authorization)
{
    public async Task<UserAuthSnapshot> RequireAsync(string permission)
    {
        var subject = await snapshots.GetAsync(current.Principal) ?? throw new AppException("登录已失效，请重新登录。");
        var result = await authorization.AuthorizeAsync(current.Principal, null, $"PERM:{permission}");
        if (!result.Succeeded) throw new AppException("没有此操作权限。");
        if (!EnvironmentAllowed(subject)) throw new AppException("当前时间不在账号允许访问的 UTC 时段内。");
        return subject;
    }

    public async Task RequireResourceAsync(string permission, SysUser resource)
    {
        var result = await authorization.AuthorizeAsync(current.Principal, resource, new UserResourceRequirement(permission));
        if (!result.Succeeded) throw new AppException("目标用户不在允许的数据范围内。");
    }

    public async Task<UserAuthSnapshot> RequireSuperAdminAsync(string permission)
    {
        var subject = await RequireAsync(permission);
        if (!subject.IsSuperAdmin) throw new AppException("角色、授权属性和账号创建/删除仅允许超级管理员操作。");
        return subject;
    }

    private static bool EnvironmentAllowed(UserAuthSnapshot subject)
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
