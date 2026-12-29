using System.Collections.Frozen;
using System.Security.Claims;
using AccessControl.Data;
using Microsoft.EntityFrameworkCore;

namespace AccessControl.Security;

//当前应用进程内，不同用户、不同浏览器调用相关业务方法时，共用同一个 gate
public sealed class MutationGate
    {
        private readonly SemaphoreSlim semaphore = new(1, 1);
    //同一时间只发放一个许可
    public async Task<IDisposable> EnterAsync()
        {
            await semaphore.WaitAsync();
        //有许可：取得许可，继续执行。
        //没许可：异步等待，直到可以取得许可。
            return new Lease(semaphore);
        }
        private sealed class Lease(SemaphoreSlim semaphore) : IDisposable
    //负责归还许可
    {
        public void Dispose() => semaphore.Release();
        }
    }

//确保一旦用户被禁用或改了权限，旧 Token 立刻作废，因为
/*
 共享的 SessionInvalidator
    ├── Provider A
    ├── Provider B
    └── Provider C
*/
public sealed class SessionInvalidator(ILogger<SessionInvalidator> logger)
    //这一个订阅——推送模型 
{
    public event Action<Guid>? Invalidated; //它是事件，背后的多播委托保存着订阅的方法和对应对象
    public void Publish(Guid userId)
    {
        foreach (var subscriber in Invalidated?.GetInvocationList() ?? [])
            //这个里面是事件List
        {
            try { ((Action<Guid>)subscriber)(userId); }
            //本质上调用的是JwtAuthenticationStateProvider里面的invalidator.Invalidated +=后面的方法
            catch (Exception ex) { logger.LogWarning(ex, "Failed to notify a disconnected circuit"); }
        }
    }
}

public sealed record RoleSnapshot(string Code, DataScope Scope, FrozenSet<string> Permissions, 
    string ScopeAttributeCode = "");


public sealed record UserAuthSnapshot(Guid Id,
    string UserName,
    string Stamp,
    bool IsSuperAdmin,
    string DepartmentCode,
    RoleSnapshot[] Roles,  //这个是角色快照，不是用户快照
    FrozenDictionary<string, FrozenSet<string>> Attributes //一个属性键，对应一组不重复的字符串值
    /*
     * 利用查询数据库的时候使用Group分组把里面的取出来并且赋值。  
     Attributes
    ├─ "AccessUtcHours" → ["08:00-12:00", "13:00-17:00"]
    ├─ "某个部门属性键" → ["研发部", "生产部"]
    └─ "某个区域属性键" → ["华东"]
     */
    )
{
    public bool HasPermission(string code) => IsSuperAdmin || Roles.Any(r => r.Permissions.Contains(code)
    //这个表示只要任一一个角色包含了这个权限就可以返回真  
    );
}

public sealed class UserAuthSnapshotService(
    IDbContextFactory<AuthDbContext> factory,
    RedisSecurityStampCache redis  // Redis 同时保存当前安全戳和按安全戳分版本的完整权限快照。
    )
{
    //UserAuthSnapshot返回的是一个用户快照  
    public async Task<UserAuthSnapshot?> GetAsync(ClaimsPrincipal principal)
    //通常 JWT 签发后，在过期（exp）前服务器无法直接将其作废。
    //这段代码通过引入 SecurityStamp（安全戳）和 Redis 缓存解决了这个问题：
    {
        if (principal.Identity?.IsAuthenticated != true ||  //该身份是否已被认证中间件验证通过
            !Guid.TryParse(principal.FindFirstValue("sub"), out var id) ||
            !long.TryParse(principal.FindFirstValue("exp"), out var exp) ||
            DateTimeOffset.UtcNow.ToUnixTimeSeconds() >= exp) return null;
        return await GetAsync(id, principal.FindFirstValue("sst") ?? "");//"sst" (Security Stamp)：自定义的安全戳字段
    }

    public async Task<UserAuthSnapshot?> GetAsync(Guid id, string stamp)
    {
        var currentStamp = await redis.GetAsync(id, async () => {
            await using var db = await factory.CreateDbContextAsync();
            return await db.Users.AsNoTracking().Where(u => u.Id == id && u.IsEnabled)
                .Select(u => u.SecurityStamp).SingleOrDefaultAsync() ?? "!";
        });
        if (currentStamp == "!" || currentStamp != stamp) return null;
        var key = $"auth:{id}:{stamp}";
        //redis中有两个表，一个是安全戳的表格保证当前用户当前用户的权限是最新的
        //还有一个就是保证在当前安全戳中的用户信息可以减少数据库的访问防止数据库的高频访问  
        return await redis.GetSnapshotAsync(key, async () => {
            await using var db = await factory.CreateDbContextAsync();
            var user = await db.Users.AsNoTracking().Include(u => u.Attributes)
                .Include(u => u.UserRoles).ThenInclude(ur => ur.Role).ThenInclude(r => r.RolePermissions)
                .ThenInclude(rp => rp.Permission).AsSingleQuery().SingleOrDefaultAsync(u => u.Id == id);
            if (user is null || !user.IsEnabled || user.SecurityStamp != stamp) return null;
            var result = new UserAuthSnapshot(user.Id, user.UserName, stamp, user.IsSuperAdmin, "",
                user.UserRoles.Where(x => x.Role.IsEnabled).Select(x => new RoleSnapshot(x.Role.Code, x.Role.DataScope,
                    x.Role.RolePermissions.Select(p => p.Permission.Code).ToFrozenSet(StringComparer.Ordinal), x.Role.ScopeAttributeCode)).ToArray(),
                user.Attributes.GroupBy(a => a.AttrKey).ToFrozenDictionary(g => g.Key,
                    g => g.Select(a => a.AttrValue).ToFrozenSet(StringComparer.Ordinal), StringComparer.Ordinal));
            return result;
        });
    }

    public async Task RemoveAsync(Guid id, string oldStamp)
    {
        await redis.RemoveAsync(id, oldStamp);
    }
}

public sealed class CurrentUserContext //里面存放安全戳和JWT一些信息不直接存放用户信息  
{
    public ClaimsPrincipal Principal { get; private set; } = new(new ClaimsIdentity());
    internal void Set(ClaimsPrincipal principal) => Principal = principal;
}

public sealed class AppException(string message, string? field = null) : Exception(message)
{
    public string? Field { get; } = field;
}
