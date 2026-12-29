using static TestLog;
using AccessControl.Security;
using Microsoft.AspNetCore.Components.Server.ProtectedBrowserStorage;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.JSInterop;

internal static class SessionStateTests
{
    public static async Task RunAsync(IServiceProvider services)
    {
        using var scope = services.CreateScope();
        var sp = scope.ServiceProvider;
        var js = new BrowserStorage();
        var storage = new ProtectedLocalStorage(js, sp.GetRequiredService<IDataProtectionProvider>());
        var current = sp.GetRequiredService<CurrentUserContext>();
        var auth = sp.GetRequiredService<AuthService>();
        using var provider = new JwtAuthenticationStateProvider(sp.GetRequiredService<ILoggerFactory>(), storage,
            sp.GetRequiredService<JwtTokenGenerator>(), auth, sp.GetRequiredService<UserAuthSnapshotService>(),
            current, sp.GetRequiredService<SessionInvalidator>(), js);
        var changes = 0;
        provider.AuthenticationStateChanged += _ => changes++;
        await provider.SynchronizeStorageAsync();
        Check(changes == 0, "Anonymous synchronization does not reset login form");
        await provider.LoginAsync("admin", "TestingOnly-Admin123!");
        await provider.SynchronizeStorageAsync(); await provider.SynchronizeStorageAsync();
        Check(changes == 1 && current.Principal.Identity!.IsAuthenticated, "Repeated same-token synchronization does not recreate authorized pages");

        // 另一标签页换成 alice，旧电路必须保持匿名，不能下一分钟偷偷恢复成 alice。
        var alice = await auth.LoginAsync("alice", "Changed-Alice123!");
        const string key = "access-control.session.v1";
        await storage.SetAsync(key, alice);
        await provider.SynchronizeStorageAsync(); await provider.SynchronizeStorageAsync();
        Check(changes == 2 && current.Principal.Identity?.IsAuthenticated != true, "Cross-tab account change stays signed out on repeated synchronization");
        await provider.LoginAsync("alice", "Changed-Alice123!");
        Check(changes == 3 && current.Principal.FindFirst("name")?.Value == "alice", "Explicit login can bind the circuit to a new account");
        // 父类复检直接设置状态时，CurrentUserContext 仍须同步。
        provider.SetAuthenticationState(Task.FromResult(new Microsoft.AspNetCore.Components.Authorization.AuthenticationState(new(new System.Security.Claims.ClaimsIdentity()))));
        Check(current.Principal.Identity?.IsAuthenticated != true, "Base-provider sign-out synchronizes CurrentUserContext");
        await provider.SynchronizeStorageAsync();
        var before = changes;
        await auth.LogoutAllAsync(alice.RefreshToken);
        Check(changes == before + 1 && current.Principal.Identity?.IsAuthenticated != true, "Real session invalidation still notifies the provider");
        await provider.SynchronizeStorageAsync();
        Check(current.Principal.Identity?.IsAuthenticated != true, "Revoked storage token cannot restore a session");
        Console.WriteLine("PASS: 7 session-state assertions.");
    }

    // 仅替换浏览器 JS 边界；JWT、加密本地存储、Redis、安全戳及事件使用真实实现。
    private sealed class BrowserStorage : IJSRuntime
    {
        private readonly Dictionary<string, string> values = [];
        public ValueTask<T> InvokeAsync<T>(string identifier, object?[]? args) => InvokeAsync<T>(identifier, default, args);
        public async ValueTask<T> InvokeAsync<T>(string identifier, CancellationToken cancellationToken, object?[]? args)
        {
            switch (identifier)
            {
                case "localStorage.getItem": return (T)(object?)values.GetValueOrDefault((string)args![0]!)!;
                case "localStorage.setItem": values[(string)args![0]!] = (string)args[1]!; break;
                case "localStorage.removeItem": values.Remove((string)args![0]!); break;
                case "authSession.withLock":
                    var provider = ((DotNetObjectReference<JwtAuthenticationStateProvider>)args![0]!).Value;
                    if ((string)args[1]! == nameof(provider.StoreLoginAsync)) await provider.StoreLoginAsync();
                    else throw new NotSupportedException((string)args[1]!);
                    break;
                default: throw new NotSupportedException(identifier);
            }
            return default!;
        }
    }
}
