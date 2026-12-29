using System.Net;
using System.Net.Http.Headers;
using System.Security.Claims;
using System.Text;
using AccessControl.Data;
using AccessControl.Security;
using AccessControl.Services;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;
using static TestLog;

internal static class IntegrationSuite
{
    public static async Task<int> Main(string[] args)
    {
        if (args.Length > 0 && args[0] == "--seed")
        {
            if (args.Length != 3) throw new ArgumentException("--seed <absolute database path> <output directory>");
            await ManualTestData.SeedAsync(Path.GetFullPath(args[1]), Path.GetFullPath(args[2]));
            return 0;
        }
        DirectoryPath = Path.Combine(TestApp.Root, "artifacts/tests", DateTime.UtcNow.ToString("yyyyMMdd-HHmmss") + "-" + Guid.NewGuid().ToString("N")[..6]);
        Directory.CreateDirectory(DirectoryPath);
        await Group("启动与测试套件", async () => {
            await using var app = new TestApp(DirectoryPath);
            await Group("JWT、刷新令牌、账号管理与 HTTP", () => Authentication(app));
            await Group("角色、ABAC 与属性管理", () => AttributeRuleTests.RunAsync(app));
            await Group("Redis 缓存与故障降级", () => RedisTests.RunAsync(app));
            await Group("Blazor 属性编辑器", AttributeEditorTests.RunAsync);
            await Group("Blazor 用户表单与角色分区", () => UserFormTests.RunAsync(app));
            await Group("Blazor 会话同步", () => SessionStateTests.RunAsync(app.Services));
            await Group("数据库迁移", () => MigrationTests.RunAsync(DirectoryPath));
            await Group("用户系统审计记录", () => UserAuditTests.RunAsync(DirectoryPath));
            await Group("可重复导入的手工测试数据", () => DemoDataTests.RunAsync(DirectoryPath));
        });
        await Save();
        return Failed == 0 ? 0 : 1;
    }

    private static async Task Authentication(TestApp app)
    {
        Check((await app.Client.GetAsync("/health")).StatusCode == HttpStatusCode.OK, "HTTP 健康检查成功");
        Check((await app.Client.GetAsync("/users")).StatusCode == HttpStatusCode.OK, "用户页面匿名加载外壳");
        Check((await app.Client.GetAsync("/api/me")).StatusCode == HttpStatusCode.Unauthorized, "无 JWT 的 API 请求被拒绝");
        using var admin = await app.Login("ADMIN", TestApp.Password);
        Check(admin.Current.Principal.Identity?.Name == "admin", "登录用户名忽略大小写，JWT 名称映射正确");
        app.Client.DefaultRequestHeaders.Authorization = new("Bearer", admin.Pair.AccessToken);
        Check((await app.Client.GetAsync("/api/me")).StatusCode == HttpStatusCode.OK, "合法 JWT 通过 HTTP 认证");
        var jwt = new JsonWebToken(admin.Pair.AccessToken);
        Check(!jwt.Claims.Any(c => c.Type is "role" or "permission"), "JWT 不内嵌权限快照");
        var parts = admin.Pair.AccessToken.Split('.');
        parts[1] = Base64UrlEncoder.Encode(Encoding.UTF8.GetBytes("{\"sub\":\"attacker\"}"));
        Check(await app.Tokens.ValidateAsync(string.Join('.', parts)) is null, "篡改 JWT 被拒绝");
        var settings = app.Services.GetRequiredService<JwtSettings>();
        string Forge(string issuer, string audience, DateTime expires, string key) => new JsonWebTokenHandler().CreateToken(new SecurityTokenDescriptor {
            Issuer = issuer, Audience = audience, IssuedAt = expires.AddMinutes(-30), NotBefore = expires.AddMinutes(-30), Expires = expires,
            Subject = new ClaimsIdentity([new Claim("sub", Guid.NewGuid().ToString())]),
            SigningCredentials = new(new SymmetricSecurityKey(Encoding.UTF8.GetBytes(key)), SecurityAlgorithms.HmacSha256)
        });
        foreach (var (issuer, audience, expiry, key, name) in new[] {
            ("wrong", settings.Audience, DateTime.UtcNow.AddMinutes(1), settings.SigningKey, "错误签发者"),
            (settings.Issuer, "wrong", DateTime.UtcNow.AddMinutes(1), settings.SigningKey, "错误受众"),
            (settings.Issuer, settings.Audience, DateTime.UtcNow.AddMinutes(-1), settings.SigningKey, "过期令牌"),
            (settings.Issuer, settings.Audience, DateTime.UtcNow.AddMinutes(1), new string('x',48), "错误签名") })
            Check(await app.Tokens.ValidateAsync(Forge(issuer, audience, expiry, key)) is null, name + "被拒绝");
        Check(await app.Tokens.ValidateAsync(null) is null && await app.Tokens.ValidateAsync("garbage") is null, "空和畸形 JWT 被拒绝");
        await Reject(() => admin.Auth.LoginAsync("admin", "wrong"), "错误密码被拒绝");
        await Reject(() => admin.Users.CreateAsync("weak", "weak"), "弱密码被拒绝");
        await Reject(() => admin.Users.CreateAsync("", TestApp.UserPassword), "空用户名被拒绝");
        await Reject(() => admin.Users.CreateAsync("old_dept", TestApp.UserPassword, "IT"), "禁止旧固定部门字段");
        await Reject(() => admin.Users.CreateAsync("bad_hours", TestApp.UserPassword, accessHours: ["22:00-06:00"]), "创建时禁止跨午夜时段");
        foreach (var name in new[] { "alice", "bob", "charlie", "hours_user", "no_roles" })
            await admin.Users.CreateAsync(name, TestApp.UserPassword);
        await Reject(() => admin.Users.CreateAsync("ALICE", TestApp.UserPassword), "用户名规范化唯一");
        Check((await admin.Users.ListAsync()).Total == 6, "创建失败不产生残留用户");
        using var alice = await app.Login("alice");
        await Reject(() => alice.Users.ListAsync(), "没有角色时即使登录也不能查看列表");
        await Reject(() => alice.Users.CreateAsync("illegal", TestApp.UserPassword), "普通账号不能创建账号");
        await Reject(() => admin.Users.DeleteAsync(admin.Id), "不能删除本人或超级管理员");
        await Reject(() => admin.Users.UpdateAsync(admin.Id, false), "不能停用本人");
        await Reject(() => admin.Users.SetGrantsAsync(admin.Id, [], [new(AccessHours.Key, AccessHours.AllDay)]), "超管也不能给自己分配角色", "不能修改自己的");
        await Reject(() => admin.Attributes.SaveAsync(admin.Id, [new(AccessHours.Key, AccessHours.AllDay)]), "超管也不能修改本人属性和时间", "不能修改自己的");
        Check(await app.Snapshots.GetAsync(admin.Current.Principal) is not null, "被拒绝的本人授权操作不撤销会话");

        var old = alice.Pair;
        var oldStamp = alice.Current.Principal.FindFirstValue("sst");
        var next = await alice.Auth.RefreshAsync(old.RefreshToken);
        Check(next is not null && next.RefreshToken != old.RefreshToken && next.AccessToken != old.AccessToken, "刷新同时轮换双令牌");
        var nextPrincipal = (await app.Tokens.ValidateAsync(next!.AccessToken))!;
        Check(nextPrincipal.FindFirstValue("sst") == oldStamp && nextPrincipal.FindFirstValue("jti") != alice.Current.Principal.FindFirstValue("jti"), "正常刷新保留安全戳并更新 jti");
        await using (var db = await app.Factory.CreateDbContextAsync())
        {
            var previous = await db.RefreshTokens.SingleAsync(t => t.TokenHash == JwtTokenGenerator.Hash(old.RefreshToken));
            var replacement = await db.RefreshTokens.SingleAsync(t => t.TokenHash == JwtTokenGenerator.Hash(next.RefreshToken));
            Check(previous.IsRevoked && previous.ConsumedAtUtc is not null, "旧刷新令牌标记已消耗");
            Check(previous.FamilyId == replacement.FamilyId && previous.ExpiresAtUtc == replacement.ExpiresAtUtc, "轮换保留令牌家族和绝对过期时间");
            Check(!await db.RefreshTokens.AnyAsync(t => t.TokenHash == next.RefreshToken), "数据库仅存刷新令牌哈希");
        }
        Check(await alice.Auth.RefreshAsync(old.RefreshToken) is null, "重放旧刷新令牌被拒绝");
        Check(await alice.Auth.RefreshAsync(next.RefreshToken) is null && await app.Snapshots.GetAsync(nextPrincipal) is null, "重放撤销后继令牌与 JWT");
        await alice.Login("alice", TestApp.UserPassword);
        var parallel = await Task.WhenAll(alice.Auth.RefreshAsync(alice.Pair.RefreshToken), alice.Auth.RefreshAsync(alice.Pair.RefreshToken));
        Check(parallel.Count(p => p is not null) == 1, "并发刷新最多成功一次");
        Check(await alice.Auth.RefreshAsync(parallel.Single(p => p is not null)!.RefreshToken) is null, "并发重放同样撤销后继令牌");
        Check(await alice.Auth.RefreshAsync("short") is null, "短刷新令牌被拒绝，事务正常释放");
        await alice.Login("alice", TestApp.UserPassword);
        await alice.Auth.LogoutAllAsync(alice.Pair.RefreshToken);
        Check(await app.Snapshots.GetAsync(alice.Current.Principal) is null && await alice.Auth.RefreshAsync(alice.Pair.RefreshToken) is null, "退出撤销所有会话");
        await alice.Login("alice", TestApp.UserPassword);
        await admin.Users.ResetPasswordAsync(alice.Id, "Changed-Alice123!");
        Check(await app.Snapshots.GetAsync(alice.Current.Principal) is null && await alice.Auth.RefreshAsync(alice.Pair.RefreshToken) is null, "重置密码撤销双令牌");
        await Reject(() => alice.Auth.LoginAsync("alice", TestApp.UserPassword), "旧密码失效");
        await alice.Login("alice", "Changed-Alice123!");

        var bobId = await app.Id("bob");
        for (var i = 0; i < 5; i++) await Reject(() => admin.Auth.LoginAsync("bob", "wrong"), $"错误密码计数 {i + 1}");
        await Reject(() => admin.Auth.LoginAsync("bob", TestApp.UserPassword), "五次失败后正确密码也暂时锁定");
        await admin.Users.ResetPasswordAsync(bobId, TestApp.UserPassword);
        using var bob = await app.Login("bob");
        await Reject(() => bob.Users.ChangeOwnPasswordAsync("wrong", "Changed-Bob123!"), "修改本人密码必须验证旧密码");
        await bob.Users.ChangeOwnPasswordAsync(TestApp.UserPassword, "Changed-Bob123!");
        Check(await app.Snapshots.GetAsync(bob.Current.Principal) is null, "本人改密码允许且撤销旧会话");

        var charlieId = await app.Id("charlie");
        using var charlie = await app.Login("charlie");
        await admin.Users.UpdateAsync(charlieId, false);
        Check(await app.Snapshots.GetAsync(charlie.Current.Principal) is null, "禁用账号立即使安全戳失效");
        await Reject(() => charlie.Auth.LoginAsync("charlie", TestApp.UserPassword), "禁用账号不能登录");
        app.Client.DefaultRequestHeaders.Authorization = new("Bearer", charlie.Pair.AccessToken);
        Check((await app.Client.GetAsync("/api/me")).StatusCode == HttpStatusCode.Unauthorized, "HTTP 拒绝撤销的安全戳");
        await admin.Users.UpdateAsync(charlieId, true);
        await charlie.Login("charlie", TestApp.UserPassword);
        await admin.Users.DeleteAsync(charlieId);
        await using (var db = await app.Factory.CreateDbContextAsync())
            Check(!await db.Users.AnyAsync(u => u.Id == charlieId) && !await db.RefreshTokens.AnyAsync(t => t.UserId == charlieId), "删除账号级联清理令牌");

        using var hours = await app.Login("hours_user");
        await app.MutateHours(hours.Id, [TestApp.OutsideNow()]);
        await Reject(() => hours.Auth.LoginAsync("hours_user", TestApp.UserPassword), "北京时间范围外禁止登录", "北京时间");
        Check(await hours.Auth.RefreshAsync(hours.Pair.RefreshToken) is null, "北京时间范围外禁止刷新");
        app.Client.DefaultRequestHeaders.Authorization = new("Bearer", hours.Pair.AccessToken);
        Check((await app.Client.GetAsync("/api/me")).StatusCode == HttpStatusCode.Unauthorized, "已签发 JWT 在时间范围外也不能访问 HTTP");
        await app.MutateHours(hours.Id, []);
        await Reject(() => hours.Auth.LoginAsync("hours_user", TestApp.UserPassword), "缺失访问时间拒绝登录");
        await app.MutateHours(hours.Id, [AccessHours.AllDay]);
        await hours.Login("hours_user", TestApp.UserPassword);
        Check(hours.Current.Principal.Identity!.IsAuthenticated, "恢复允许时间后可重新登录");
    }
}

