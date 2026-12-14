using System.Net;
using System.Net.Http.Headers;
using System.Security.Claims;
using System.Text;
using AccessControl.Data;
using AccessControl.Security;
using AccessControl.Services;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.Hosting;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.Extensions.Logging.Abstractions;
using System.Data.Common;
using StackExchange.Redis;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

internal static class IntegrationSuite
{
    private static int passed;
    public static async Task Main()
    {
        var testDirectory = Path.Combine(Path.GetTempPath(), "access-control-tests", Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(testDirectory);
        Environment.SetEnvironmentVariable("ConnectionStrings__AuthDatabase", $"Data Source={Path.Combine(testDirectory, "auth.db")};Foreign Keys=True");
        Environment.SetEnvironmentVariable("Jwt__SigningKey", "test-only-key-please-never-use-in-production-1234567890");
        Environment.SetEnvironmentVariable("Bootstrap__Password", "TestingOnly-Admin123!");
        var sql = new QueryCounter();
        await using var app = new WebApplicationFactory<Program>().WithWebHostBuilder(builder => {
            builder.UseContentRoot(Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "../../../../../src/AccessControl")));
            builder.ConfigureServices(services => services.AddDbContextFactory<AuthDbContext>(options => options.AddInterceptors(sql)));
        });
        using var client = app.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false });
        using var adminScope = app.Services.CreateScope();
        var auth = adminScope.ServiceProvider.GetRequiredService<AuthService>();
        var tokens = app.Services.GetRequiredService<JwtTokenGenerator>();
        var snapshots = app.Services.GetRequiredService<UserAuthSnapshotService>();
        var stamps = app.Services.GetRequiredService<RedisSecurityStampCache>();
        var redis = app.Services.GetRequiredService<IConnectionMultiplexer>();
        var factory = app.Services.GetRequiredService<IDbContextFactory<AuthDbContext>>();
        var adminCurrent = adminScope.ServiceProvider.GetRequiredService<CurrentUserContext>();
        var users = adminScope.ServiceProvider.GetRequiredService<UserManagementService>();
        var roles = adminScope.ServiceProvider.GetRequiredService<RoleManagementService>();

        Check((await client.GetAsync("/health")).StatusCode == HttpStatusCode.OK, "Application boots and applies SQLite migration");
        Check((await client.GetAsync("/users")).StatusCode == HttpStatusCode.OK, "Direct protected-route navigation serves anonymous shell");
        Check((await client.GetAsync("/api/me")).StatusCode == HttpStatusCode.Unauthorized, "REST rejects missing JWT");
        var adminTokens = await auth.LoginAsync("ADMIN", "TestingOnly-Admin123!");
        var adminPrincipal = await tokens.ValidateAsync(adminTokens.AccessToken) ?? throw new Exception("Invalid login token");
        adminCurrent.Set(adminPrincipal);
        Check(adminPrincipal.Identity?.Name == "admin", "Case-insensitive login and JWT name mapping");
        Check(!stamps.IsDegraded && await redis.GetDatabase().PingAsync() < TimeSpan.FromSeconds(5), "Real Redis is reachable (not silently testing DB fallback)");
        await snapshots.GetAsync(adminPrincipal);
        var warmQueries = sql.Reads;
        await snapshots.GetAsync(adminPrincipal);
        Check(sql.Reads == warmQueries, "Warm GetAsync checks Redis stamp and snapshot with ZERO SQLite SELECTs");
        var snapshotKey = stamps.SnapshotKey($"auth:{adminPrincipal.FindFirstValue("sub")}:{adminPrincipal.FindFirstValue("sst")}");
        Check(await redis.GetDatabase().KeyExistsAsync(snapshotKey), "Full versioned permission snapshot is stored in Redis");
        var freshSnapshots = new UserAuthSnapshotService(factory, stamps);
        var fromRedis = await freshSnapshots.GetAsync(adminPrincipal);
        Check(fromRedis?.Stamp == adminPrincipal.FindFirstValue("sst") && sql.Reads == warmQueries,
            "Fresh snapshot service restores full snapshot from Redis without local memory or SQL");
        var adminKey = stamps.Key(Guid.Parse(adminPrincipal.FindFirstValue("sub")!));
        Check(await redis.GetDatabase().StringGetAsync(adminKey) == adminPrincipal.FindFirstValue("sst"), "Redis contains the enabled user's security stamp");
        var ttl = await redis.GetDatabase().KeyTimeToLiveAsync(adminKey);
        Check(ttl > TimeSpan.Zero && ttl <= TimeSpan.FromMinutes(5), "Redis stamps have bounded TTL");
        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", adminTokens.AccessToken);
        Check((await client.GetAsync("/api/me")).StatusCode == HttpStatusCode.OK, "JwtBearer and DI share token validation");

        var jwt = new JsonWebToken(adminTokens.AccessToken);
        Check(!jwt.Claims.Any(c => c.Type is "permission" or "role"), "JWT does not embed cached permissions");
        var split = adminTokens.AccessToken.Split('.');
        split[1] = Base64UrlEncoder.Encode(Encoding.UTF8.GetBytes("{\"sub\":\"attacker\"}"));
        Check(await tokens.ValidateAsync(string.Join('.', split)) is null, "Tampered JWT rejected");
        var settings = app.Services.GetRequiredService<JwtSettings>();
        string Forge(string issuer, string audience, DateTime expires, string key) => new JsonWebTokenHandler().CreateToken(new SecurityTokenDescriptor {
            Issuer = issuer, Audience = audience, IssuedAt = expires.AddMinutes(-30), NotBefore = expires.AddMinutes(-30), Expires = expires,
            Subject = new ClaimsIdentity([new Claim("sub", Guid.NewGuid().ToString())]),
            SigningCredentials = new(new SymmetricSecurityKey(Encoding.UTF8.GetBytes(key)), SecurityAlgorithms.HmacSha256)
        });
        Check(await tokens.ValidateAsync(Forge("wrong", settings.Audience, DateTime.UtcNow.AddMinutes(1), settings.SigningKey)) is null, "Wrong issuer rejected");
        Check(await tokens.ValidateAsync(Forge(settings.Issuer, "wrong", DateTime.UtcNow.AddMinutes(1), settings.SigningKey)) is null, "Wrong audience rejected");
        Check(await tokens.ValidateAsync(Forge(settings.Issuer, settings.Audience, DateTime.UtcNow.AddMinutes(-1), settings.SigningKey)) is null, "Expired JWT rejected without clock skew");
        Check(await tokens.ValidateAsync(Forge(settings.Issuer, settings.Audience, DateTime.UtcNow.AddMinutes(1), new string('x', 48))) is null, "Wrong signing key rejected");
        await Reject(() => auth.LoginAsync("admin", "incorrect"), "Wrong password rejected");

        await users.CreateAsync("alice", "TestingOnly-Alice123!", "IT");
        await users.CreateAsync("bob", "TestingOnly-Bob123!", "HR");
        await users.CreateAsync("charlie", "TestingOnly-Charlie123!", "IT");
        await Reject(() => users.CreateAsync("ALICE", "TestingOnly-Alice123!", "IT"), "Normalized username uniqueness enforced");
        await Reject(() => users.CreateAsync("weak", "weak", "IT"), "Weak passwords rejected");
        var all = await users.ListAsync();
        var alice = all.Items.Single(u => u.UserName == "alice");
        var bob = all.Items.Single(u => u.UserName == "bob");
        var charlie = all.Items.Single(u => u.UserName == "charlie");
        var reader = (await roles.ListAsync()).Single();
        await users.SetGrantsAsync(alice.Id, [reader.Id], []);

        using var aliceScope = app.Services.CreateScope();
        var aliceCurrent = aliceScope.ServiceProvider.GetRequiredService<CurrentUserContext>();
        var aliceUsers = aliceScope.ServiceProvider.GetRequiredService<UserManagementService>();
        async Task<TokenPair> SignInAlice()
        {
            var pair = await auth.LoginAsync("alice", "TestingOnly-Alice123!");
            aliceCurrent.Set((await tokens.ValidateAsync(pair.AccessToken))!); return pair;
        }
        var aliceTokens = await SignInAlice();
        var department = await aliceUsers.ListAsync(pageSize: 1);
        Check(department.Total == 3 && department.Items.Count == 1 && department.Items.All(u => u.DepartmentCode == "IT"), "Department ABAC runs in SQL before count and pagination");
        await Reject(async () => { await aliceUsers.GetAsync(bob.Id); }, "Out-of-scope user read rejected");
        await Reject(() => aliceUsers.UpdateAsync(charlie.Id, "IT", false), "Missing RBAC blocks direct DI write");
        await Reject(() => aliceUsers.SetGrantsAsync(alice.Id, [reader.Id], []), "User cannot grant themselves roles");

        var permissionList = await roles.PermissionsAsync();
        Guid Perm(string code) => permissionList.Single(p => p.Code == code).Id;
        await roles.SaveAsync(null, "IT_EDITOR", "IT editor", DataScope.Department, true, [Perm("user:edit")]);
        var editor = (await roles.ListAsync()).Single(r => r.Code == "IT_EDITOR");
        await roles.SaveAsync(null, "ALL_READER", "All reader", DataScope.All, true, [Perm("user:view")]);
        var allReader = (await roles.ListAsync()).Single(r => r.Code == "ALL_READER");
        await users.SetGrantsAsync(alice.Id, [allReader.Id, editor.Id], []);
        Check(!await redis.GetDatabase().KeyExistsAsync(stamps.SnapshotKey($"auth:{alice.Id}:{aliceCurrent.Principal.FindFirstValue("sst")}")),
            "Sensitive change deletes the old versioned Redis snapshot");
        Check(await snapshots.GetAsync(aliceCurrent.Principal) is null, "Role assignment revokes cached JWT immediately");
        await SignInAlice();
        Check((await aliceUsers.ListAsync()).Total == 4, "All scope allows all users for view permission");
        await Reject(() => aliceUsers.UpdateAsync(bob.Id, "HR", false), "All-view scope does not leak into edit permission");
        await Reject(() => aliceUsers.UpdateAsync(charlie.Id, "HR", true), "ABAC checks destination department on update");
        await aliceUsers.UpdateAsync(charlie.Id, "IT", false);
        Check(!(await users.GetAsync(charlie.Id)).User.IsEnabled, "Authorized in-scope write succeeds");
        await users.UpdateAsync(charlie.Id, "IT", true);
        await Reject(() => aliceUsers.UpdateAsync(alice.Id, "IT", false), "Self administration blocked");

        await roles.SaveAsync(reader.Id, reader.Code, reader.Name, DataScope.SubjectAttributes, true, [Perm("user:view")]);
        await users.SetGrantsAsync(alice.Id, [reader.Id], [new("DepartmentCode", "HR"), new("SceneCode", "SCENE_A")]);
        await SignInAlice();
        Check((await aliceUsers.ListAsync()).Items.Single().Id == bob.Id, "Subject attribute scope filters resource department");
        await users.SetGrantsAsync(alice.Id, [reader.Id], []);
        await SignInAlice();
        Check((await aliceUsers.ListAsync()).Total == 0, "Missing subject attributes fail closed");
        await users.SetGrantsAsync(alice.Id, [reader.Id], [new("DepartmentCode", "HR"), new("AccessUtcHours", "invalid")]);
        await SignInAlice();
        await Reject(async () => { await aliceUsers.ListAsync(); }, "Malformed environment rule fails closed");
        await users.SetGrantsAsync(alice.Id, [reader.Id], [new("DepartmentCode", "HR"), new("AccessUtcHours", "0-24")]);
        await SignInAlice();
        Check((await aliceUsers.ListAsync()).Total == 1, "Server UTC environment rule applied");

        aliceTokens = await SignInAlice();
        await roles.SaveAsync(reader.Id, reader.Code, reader.Name, DataScope.Self, true, [Perm("user:view")]);
        Check(await snapshots.GetAsync(aliceCurrent.Principal) is null, "Role definition change revokes every assigned user");
        Check(await auth.RefreshAsync(aliceTokens.RefreshToken) is null, "Role change revokes refresh tokens transactionally");
        await SignInAlice();
        Check((await aliceUsers.ListAsync()).Items.Single().Id == alice.Id, "Self scope restricts list to current user");

        aliceTokens = await SignInAlice();
        await users.UpdateAsync(alice.Id, "IT", false);
        Check(await snapshots.GetAsync(aliceCurrent.Principal) is null, "Disabled account invalidates access token");
        Check(await auth.RefreshAsync(aliceTokens.RefreshToken) is null, "Disabled account cannot refresh");
        await Reject(() => auth.LoginAsync("alice", "TestingOnly-Alice123!"), "Disabled account cannot log in");
        client.DefaultRequestHeaders.Authorization = new("Bearer", aliceTokens.AccessToken);
        Check((await client.GetAsync("/api/me")).StatusCode == HttpStatusCode.Unauthorized, "REST rejects revoked stamp");
        await users.UpdateAsync(alice.Id, "IT", true);

        aliceTokens = await SignInAlice();
        var rotated = await auth.RefreshAsync(aliceTokens.RefreshToken);
        Check(rotated is not null && rotated.RefreshToken != aliceTokens.RefreshToken, "Refresh token rotates once");
        await using (var db = await factory.CreateDbContextAsync())
        {
            Check(await db.RefreshTokens.AnyAsync(t => t.TokenHash == JwtTokenGenerator.Hash(rotated!.RefreshToken)) &&
                !await db.RefreshTokens.AnyAsync(t => t.TokenHash == rotated!.RefreshToken), "Database only stores SHA256 refresh hashes");
        }
        Check(await auth.RefreshAsync(aliceTokens.RefreshToken) is null, "Replayed refresh rejected");
        Check(await auth.RefreshAsync(rotated!.RefreshToken) is null && await snapshots.GetAsync(aliceCurrent.Principal) is null, "Replay revokes successor and access sessions");
        aliceTokens = await SignInAlice();
        var concurrent = await Task.WhenAll(auth.RefreshAsync(aliceTokens.RefreshToken), auth.RefreshAsync(aliceTokens.RefreshToken));
        Check(concurrent.Count(x => x is not null) == 1, "Concurrent refresh admits at most one successor");
        Check(await auth.RefreshAsync(concurrent.Single(x => x is not null)!.RefreshToken) is null, "Concurrent replay invalidates family");

        aliceTokens = await SignInAlice();
        await auth.LogoutAllAsync(aliceTokens.RefreshToken);
        Check(await snapshots.GetAsync(aliceCurrent.Principal) is null && await auth.RefreshAsync(aliceTokens.RefreshToken) is null, "Logout revokes all access and refresh sessions");
        aliceTokens = await SignInAlice();
        await users.ResetPasswordAsync(alice.Id, "Changed-Alice123!");
        Check(await snapshots.GetAsync(aliceCurrent.Principal) is null && await auth.RefreshAsync(aliceTokens.RefreshToken) is null, "Password reset revokes both token types");
        await Reject(() => auth.LoginAsync("alice", "TestingOnly-Alice123!"), "Old password no longer works");
        Check(await auth.LoginAsync("alice", "Changed-Alice123!") is not null, "New password works");

        for (var i = 0; i < 5; i++) await Reject(() => auth.LoginAsync("bob", "wrong"), $"Failed login counter {i + 1}");
        await Reject(() => auth.LoginAsync("bob", "TestingOnly-Bob123!"), "Five failures lock account temporarily");
        var adminId = Guid.Parse(adminPrincipal.FindFirstValue("sub")!);
        await Reject(() => users.DeleteAsync(adminId), "Superadmin/current user deletion blocked");
        await Reject(() => users.UpdateAsync(adminId, "IT", false), "Current admin cannot disable itself");
        await roles.DeleteAsync(reader.Id);
        await users.DeleteAsync(charlie.Id);
        Check((await users.ListAsync()).Total == 3, "Role and user deletion cascade cleanly");

        // A stale read in flight must complete BEFORE invalidation, never refill after it.
        var raceId = Guid.NewGuid();
        var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var racingRead = stamps.GetAsync(raceId, async () => { entered.SetResult(); await release.Task; return "old"; });
        await entered.Task;
        var invalidation = stamps.RemoveAsync(raceId);
        release.SetResult(); await Task.WhenAll(racingRead, invalidation);
        Check(await stamps.GetAsync(raceId, () => Task.FromResult("new")) == "new", "Concurrent cache fill cannot undo invalidation");
        var snapshotEntered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var snapshotRelease = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var racingSnapshotKey = $"auth:{raceId}:old";
        var racingSnapshot = stamps.GetSnapshotAsync(racingSnapshotKey, async () => {
            snapshotEntered.SetResult(); await snapshotRelease.Task;
            return fromRedis! with { Id = raceId, Stamp = "old" };
        });
        await snapshotEntered.Task;
        var snapshotInvalidation = stamps.RemoveAsync(raceId, "old");
        snapshotRelease.SetResult(); await Task.WhenAll(racingSnapshot, snapshotInvalidation);
        Check(!await redis.GetDatabase().KeyExistsAsync(stamps.SnapshotKey(racingSnapshotKey)),
            "Concurrent snapshot fill cannot restore a deleted old-version key");
        var restarted = new RedisSecurityStampCache(redis, NullLogger<RedisSecurityStampCache>.Instance);
        Check(await restarted.GetAsync(raceId, () => Task.FromResult("new-after-restart")) == "new-after-restart", "Application restart cannot reuse stale pre-crash stamps");
        await stamps.RemoveAsync(raceId); await restarted.RemoveAsync(raceId);

        // A real unavailable Redis endpoint exercises connection-failure fallback.
        var offlineOptions = ConfigurationOptions.Parse("127.0.0.1:1,abortConnect=false,connectTimeout=100,asyncTimeout=100,connectRetry=0");
        offlineOptions.BacklogPolicy = BacklogPolicy.FailFast;
        using var offlineRedis = await ConnectionMultiplexer.ConnectAsync(offlineOptions);
        var offline = new RedisSecurityStampCache(offlineRedis, NullLogger<RedisSecurityStampCache>.Instance);
        var fallbackReads = 0;
        Task<string> ReadLatest() { fallbackReads++; return Task.FromResult(fallbackReads == 1 ? "old" : "new"); }
        await offline.GetAsync(raceId, ReadLatest);
        await offline.RemoveAsync(raceId);
        Check(await offline.GetAsync(raceId, ReadLatest) == "new" && offline.IsDegraded && fallbackReads == 2, "Redis outage always checks database, including after invalidation failure");
        var fallbackSnapshotReads = 0;
        Task<UserAuthSnapshot?> ReadSnapshot() { fallbackSnapshotReads++; return Task.FromResult(fromRedis); }
        await offline.GetSnapshotAsync(racingSnapshotKey, ReadSnapshot);
        await offline.GetSnapshotAsync(racingSnapshotKey, ReadSnapshot);
        Check(fallbackSnapshotReads == 2, "Degraded snapshot reads always use SQLite loader, never a local cache");
        Console.WriteLine($"PASS: {passed} integration assertions against real SQLite and ASP.NET Core TestServer.");
        Console.WriteLine($"Test database: {testDirectory}");
    }

    private static void Check(bool condition, string name)
    {
        if (!condition) throw new Exception($"FAIL: {name}");
        passed++; Console.WriteLine($"PASS {name}");
    }
    private static async Task Reject(Func<Task> action, string name)
    {
        try { await action(); }
        catch (AppException) { Check(true, name); return; }
        throw new Exception($"FAIL: {name} was allowed");
    }

    private sealed class QueryCounter : DbCommandInterceptor
    {
        private int reads;
        public int Reads => Volatile.Read(ref reads);
        public override ValueTask<InterceptionResult<DbDataReader>> ReaderExecutingAsync(DbCommand command,
            CommandEventData eventData, InterceptionResult<DbDataReader> result, CancellationToken cancellationToken = default)
        {
            Interlocked.Increment(ref reads);
            return ValueTask.FromResult(result);
        }
    }
}
