using System.Text.RegularExpressions;
using AccessControl.Data;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;

namespace AccessControl.Security;

public sealed class AuthService(IDbContextFactory<AuthDbContext> factory, IPasswordHasher<SysUser> hasher,
    JwtTokenGenerator tokens, JwtSettings settings, MutationGate gate,
    UserAuthSnapshotService snapshots, SessionInvalidator invalidator)
{
    // Execute a real password derivation even when the user doesn't exist.
    private static readonly SysUser Dummy = new();
    private static readonly string DummyHash = new PasswordHasher<SysUser>().HashPassword(Dummy, Guid.NewGuid().ToString());

    public async Task<TokenPair> LoginAsync(string userName, string password)
    {
        if (userName.Length > 64 || password.Length > 128) throw new AppException("用户名或密码错误，或账号暂时不可用。");
        using var lease = await gate.EnterAsync();
        //登录也加锁，是因为你的登录流程不只是“查询账号、验证密码”，还会修改数据库中的安全状态。
        await using var db = await factory.CreateDbContextAsync();
        var normalized = userName.Trim().ToUpperInvariant();
        var user = await db.Users.SingleOrDefaultAsync(u => u.NormalizedUserName == normalized);
        var verification = hasher.VerifyHashedPassword(user ?? Dummy, user?.PasswordHash ?? DummyHash, password);
        if (user is null || !user.IsEnabled || user.LockoutEndUtc > DateTime.UtcNow)
            throw new AppException("用户名或密码错误，或账号暂时不可用。");
        if (verification == PasswordVerificationResult.Failed)
        {
            user.FailedLoginCount++;
            if (user.FailedLoginCount >= 5) { user.LockoutEndUtc = DateTime.UtcNow.AddMinutes(5); user.FailedLoginCount = 0; }
            await db.SaveChangesAsync();
            //连续输入错误密码超过5次直接等待5分钟才能继续
            throw new AppException("用户名或密码错误，或账号暂时不可用。");
        }
        user.FailedLoginCount = 0; user.LockoutEndUtc = null;
        if (verification == PasswordVerificationResult.SuccessRehashNeeded)
            user.PasswordHash = hasher.HashPassword(user, password);
        // 密码正确后才提示时段，且在生成访问令牌、刷新令牌之前检查。
        if (!await IsWithinAccessHoursAsync(db, user.Id))
        {
            await db.SaveChangesAsync();
            throw new AppException("当前用户不在允许登录的时间段内（按北京时间判断），请在允许时段登录或联系管理员。");
        }
        var raw = JwtTokenGenerator.NewRefreshToken();
        db.RefreshTokens.Add(NewRefresh(user, raw, Guid.NewGuid(), DateTime.UtcNow.AddDays(settings.RefreshTokenDays)));
        //生成唯一的刷新令牌
        await db.RefreshTokens.Where(t => t.ExpiresAtUtc < DateTime.UtcNow.AddDays(-1)).ExecuteDeleteAsync();
        //删除“过期超过一天”的历史刷新令牌记录
        await db.SaveChangesAsync();
        return tokens.Create(user, raw);
    }

    public async Task<TokenPair?> RefreshAsync(string raw)
        //利用刷新令牌刷新鉴权令牌
    {
        if (raw.Length is < 32 or > 256) return null;
        using var lease = await gate.EnterAsync();
        //限制“使用同一个 gate 的这段代码”，同一时间只允许一个操作执行。
        await using var db = await factory.CreateDbContextAsync();
        await using var tx = await db.Database.BeginTransactionAsync();
        //开启事务，这个地方使用了 using和 await using 就保证不需要自己释放资源然后就可以实现自己释放了
        var hash = JwtTokenGenerator.Hash(raw);//刷新令牌检查是否对的上，先哈希
        var stored = await db.RefreshTokens.Include(t => t.User).SingleOrDefaultAsync(t => t.TokenHash == hash);
        //查找 TokenHash 等于 hash 的那条记录，并同时加载它所属的用户。找不到就返回 null
        //在AuthDbContext.cs中配置了 .Include(t => t.User)声明还需要加载关联用户。就是直接组装了
        if (stored is null || stored.ExpiresAtUtc <= DateTime.UtcNow) return null;
        //表示令牌还未过期
        if (stored.ConsumedAtUtc is not null)
            //这个表示令牌过期了但是此次刷新令牌已经被使用了
        {
            var oldStamp = stored.User.SecurityStamp;
            //保存之前的安全码
            stored.User.SecurityStamp = Guid.NewGuid().ToString("N");
            //生成新的安全码 
            await db.RefreshTokens.Where(t => t.UserId == stored.UserId).ExecuteUpdateAsync(s => s.SetProperty(t => t.IsRevoked, true));
            //把这个用户的所有刷新令牌都标记为“已撤销”。
            await db.SaveChangesAsync();
            await tx.CommitAsync();
            await snapshots.RemoveAsync(stored.UserId, oldStamp);
            //移除Redis中对应的旧的安全码
            invalidator.Publish(stored.UserId);
            //表示当前用户需要退出
            return null;
        }
        if (stored.IsRevoked || !stored.User.IsEnabled || stored.SecurityStamp != stored.User.SecurityStamp) return null;
        if (!await IsWithinAccessHoursAsync(db, stored.UserId)) return null;
        //已经被销毁/用户不能使用/用户的安全码对不上
        var consumed = await db.RefreshTokens.Where(t => t.Id == stored.Id && !t.IsRevoked && t.ConsumedAtUtc == null)
            //正确的刷新令牌
            .ExecuteUpdateAsync(s => s.SetProperty(t => t.ConsumedAtUtc, DateTime.UtcNow).SetProperty(t => t.IsRevoked, true));
        //将当前正常的刷新令牌给淘汰
        if (consumed != 1) return null;
        var next = JwtTokenGenerator.NewRefreshToken();
        db.RefreshTokens.Add(NewRefresh(stored.User, next, stored.FamilyId, stored.ExpiresAtUtc));
        //添加新的刷新令牌在当前页用户的令牌串中
        await db.SaveChangesAsync(); 
        await tx.CommitAsync();
        //最后返回JWT，刷新令牌，过期时间   的Tokenpair结构体
        return tokens.Create(stored.User, next);
    }

    public async Task LogoutAllAsync(string raw)
    {
        if (raw.Length is < 32 or > 256) return;
        using var lease = await gate.EnterAsync();
        await using var db = await factory.CreateDbContextAsync();
        await using var tx = await db.Database.BeginTransactionAsync();
        var hash = JwtTokenGenerator.Hash(raw);
        var token = await db.RefreshTokens.Include(t => t.User).SingleOrDefaultAsync(t => t.TokenHash == hash);
        if (token is null || token.IsRevoked || token.ExpiresAtUtc <= DateTime.UtcNow || token.SecurityStamp != token.User.SecurityStamp) return;
        var oldStamp = token.User.SecurityStamp;
        token.User.SecurityStamp = Guid.NewGuid().ToString("N");
        await db.RefreshTokens.Where(t => t.UserId == token.UserId).ExecuteUpdateAsync(s => s.SetProperty(t => t.IsRevoked, true));
        await db.SaveChangesAsync(); await tx.CommitAsync();
        await snapshots.RemoveAsync(token.UserId, oldStamp); invalidator.Publish(token.UserId);
    }

    private static async Task<bool> IsWithinAccessHoursAsync(AuthDbContext db, Guid userId)
    {
        var hours = await db.UserAttributes.AsNoTracking()
            .Where(a => a.UserId == userId && a.AttrKey == AccessHours.Key).Select(a => a.AttrValue).ToArrayAsync();
        // 缺失或格式不正确时同样拒绝，超级管理员也必须满足访问时间。
        return AccessHours.Allows(hours, DateTime.UtcNow);
    }

    private static SysRefreshToken NewRefresh(SysUser user, string raw, Guid family, DateTime expiry) => new() {
        UserId = user.Id, TokenHash = JwtTokenGenerator.Hash(raw), SecurityStamp = user.SecurityStamp,
        FamilyId = family, ExpiresAtUtc = expiry
    };

    public static void ValidatePassword(string password)
    {
        if (password.Length is < 12 or > 128 || !password.Any(char.IsLetter) || !password.Any(char.IsDigit))
            throw new AppException("密码须为 12～128 位，并包含字母和数字。", "Password");
    }

    public static string ValidateUserName(string name)
    {
        name = name.Trim();
        if (!Regex.IsMatch(name, @"\A[a-zA-Z0-9_.@-]{3,64}\z")) throw new AppException("用户名须为 3～64 位字母、数字或 _ . @ -。", "UserName");
        return name;
    }
}
