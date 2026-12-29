using System.Data.Common;
using System.Security.Claims;
using System.Text.Json;
using AccessControl.Data;
using AccessControl.Security;
using AccessControl.Services;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Configuration;

internal static class TestLog
{
    private static readonly List<object> results = [];
    public static int Passed { get; private set; }
    public static int Failed { get; private set; }
    public static string DirectoryPath { get; set; } = "";
    public static void Check(bool condition, string name)
    {
        results.Add(new { name, passed = condition });
        if (!condition) { Failed++; throw new InvalidOperationException("FAIL " + name); }
        Passed++; Console.WriteLine("PASS " + name);
    }
    public static async Task Reject(Func<Task> action, string name, string? message = null)
    {
        try { await action(); }
        catch (AppException ex) { Check(message is null || ex.Message.Contains(message), name); return; }
        Check(false, name + "（意外放行）");
    }
    public static async Task Group(string name, Func<Task> action)
    {
        var before = Failed;
        try { await action(); }
        catch (Exception ex)
        {
            if (before == Failed) Failed++;
            results.Add(new { name, passed = false, error = ex.ToString() });
            Console.WriteLine($"FAIL GROUP {name}: {ex}");
        }
    }
    public static async Task Save()
    {
        await File.WriteAllTextAsync(Path.Combine(DirectoryPath, "results.json"),
            JsonSerializer.Serialize(new { utc = DateTime.UtcNow, Passed, Failed, results }, new JsonSerializerOptions { WriteIndented = true }));
        Console.WriteLine($"RESULT: {Passed} passed, {Failed} failed. Artifacts: {DirectoryPath}");
    }
}

internal sealed class TestApp : IAsyncDisposable
{
    public const string Password = "TestingOnly-Admin123!";
    public const string UserPassword = "TestingOnly-User123!";
    public static string Root => Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "../../../../../"));
    public readonly QueryCounter Sql = new();
    public WebApplicationFactory<Program> Host { get; }
    public HttpClient Client { get; }
    public IServiceProvider Services => Host.Services;
    public IDbContextFactory<AuthDbContext> Factory => Services.GetRequiredService<IDbContextFactory<AuthDbContext>>();
    public JwtTokenGenerator Tokens => Services.GetRequiredService<JwtTokenGenerator>();
    public UserAuthSnapshotService Snapshots => Services.GetRequiredService<UserAuthSnapshotService>();
    public TestApp(string directory)
    {
        Directory.CreateDirectory(directory);
        Host = new WebApplicationFactory<Program>().WithWebHostBuilder(builder =>
        {
            builder.UseEnvironment("Development");
            builder.UseContentRoot(Path.Combine(Root, "src/AccessControl"));
            builder.ConfigureAppConfiguration((_, config) => config.AddInMemoryCollection(new Dictionary<string, string?> {
                ["ConnectionStrings:AuthDatabase"] = $"Data Source={Path.Combine(directory, "auth.db")};Foreign Keys=True;Default Timeout=30",
                ["Jwt:SigningKey"] = "test-only-key-never-use-in-production-1234567890",
                ["Bootstrap:Password"] = Password,
                ["Demo:Enabled"] = "false",
                ["Logging:LogLevel:Default"] = "Error"
            }));
            builder.ConfigureServices(s => {
                s.AddDbContextFactory<AuthDbContext>(o => o.AddInterceptors(Sql));
                s.AddLogging(l => l.ClearProviders().AddConsole().SetMinimumLevel(LogLevel.Error));
            });
        });
        Client = Host.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false });
    }
    public async Task<Actor> Login(string name = "admin", string? password = null)
    {
        var actor = new Actor(Services.CreateScope());
        await actor.Login(name, password ?? (name == "admin" ? Password : UserPassword));
        return actor;
    }
    public async Task<Guid> Id(string name)
    {
        await using var db = await Factory.CreateDbContextAsync();
        return await db.Users.Where(u => u.UserName == name).Select(u => u.Id).SingleAsync();
    }
    public async Task MutateHours(Guid id, string[] hours)
    {
        // Fixture-only: simulate wall-clock/session checks without rotating the stamp.
        await using var db = await Factory.CreateDbContextAsync();
        var stamp = await db.Users.Where(u => u.Id == id).Select(u => u.SecurityStamp).SingleAsync();
        await db.UserAttributes.Where(a => a.UserId == id && a.AttrKey == AccessHours.Key).ExecuteDeleteAsync();
        db.UserAttributes.AddRange(hours.Select(v => new SysUserAttribute { UserId = id, AttrKey = AccessHours.Key, AttrValue = v }));
        await db.SaveChangesAsync();
        await Snapshots.RemoveAsync(id, stamp);
    }
    public static string OutsideNow()
    {
        var hour = (DateTime.UtcNow.AddHours(8).Hour + 12) % 24;
        return $"{hour:D2}:00-{hour + 1:D2}:00";
    }
    public async ValueTask DisposeAsync() { Client.Dispose(); await Host.DisposeAsync(); }
}
internal sealed class Actor(IServiceScope scope) : IDisposable
{
    public IServiceProvider Services => scope.ServiceProvider;
    public AuthService Auth => Services.GetRequiredService<AuthService>();
    public UserManagementService Users => Services.GetRequiredService<UserManagementService>();
    public RoleManagementService Roles => Services.GetRequiredService<RoleManagementService>();
    public AttributeManagementService Attributes => Services.GetRequiredService<AttributeManagementService>();
    public CurrentUserContext Current => Services.GetRequiredService<CurrentUserContext>();
    public TokenPair Pair { get; private set; } = null!;
    public Guid Id => Guid.Parse(Current.Principal.FindFirstValue("sub")!);
    public async Task Login(string name, string password)
    {
        Pair = await Auth.LoginAsync(name, password);
        Current.Set((await Services.GetRequiredService<JwtTokenGenerator>().ValidateAsync(Pair.AccessToken))!);
    }
    public void Dispose() => scope.Dispose();
}
internal sealed class QueryCounter : DbCommandInterceptor
{
    private int reads;
    public int Reads => Volatile.Read(ref reads);
    public override ValueTask<InterceptionResult<DbDataReader>> ReaderExecutingAsync(DbCommand command, CommandEventData eventData,
        InterceptionResult<DbDataReader> result, CancellationToken cancellationToken = default)
    {
        Interlocked.Increment(ref reads);
        return ValueTask.FromResult(result);
    }
}

