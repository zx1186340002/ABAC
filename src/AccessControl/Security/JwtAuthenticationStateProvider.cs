using System.Security.Claims;
using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.AspNetCore.Components.Authorization;
using Microsoft.AspNetCore.Components.Server;
using Microsoft.AspNetCore.Components.Server.Circuits;
using Microsoft.AspNetCore.Components.Server.ProtectedBrowserStorage;
using Microsoft.JSInterop;

namespace AccessControl.Security;

/*
 AuthenticationStateProvider
    提供当前认证状态
        ↓
ServerAuthenticationStateProvider
    支持设置服务器端认证状态
        ↓
RevalidatingServerAuthenticationStateProvider
    增加定期重新验证状态的机制
        ↓
JwtAuthenticationStateProvider
    你自己实现 JWT、安全戳和浏览器存储逻辑
*/
public sealed class JwtAuthenticationStateProvider : RevalidatingServerAuthenticationStateProvider
{
    //RevalidatingServerAuthenticationStateProvider 提供了这个定期复检框架

    private const string StorageKey = "access-control.session.v1";
    //浏览器的Key

    private static ClaimsPrincipal Anonymous => new(new ClaimsIdentity());
    //这个表示的就是匿名状态，创建一个没有声明、没有认证类型的身份。
    private readonly ProtectedLocalStorage storage;
    private readonly JwtTokenGenerator tokens;
    private readonly AuthService auth;
    private readonly UserAuthSnapshotService snapshots;
    private readonly CurrentUserContext current;
    private readonly SessionInvalidator invalidator;
    private readonly IJSRuntime js;
    private readonly ILogger<JwtAuthenticationStateProvider> logger;
    private readonly DotNetObjectReference<JwtAuthenticationStateProvider> reference;
    private DateTime lastChecked = DateTime.MinValue;
    private bool initialized;

    protected override TimeSpan RevalidationInterval => TimeSpan.FromMinutes(3);
    //认证状态运行复检循环时，两次复检尝试之间等待 3 分钟
    protected override async Task<bool> ValidateAuthenticationStateAsync(AuthenticationState state, CancellationToken cancellationToken)
    => await snapshots.GetAsync(state.User) is not null;
    //执行你的身份检查逻辑，和上面的属性都由父类直接调用，返回True或者False  
    //上面两个就是定期检查时间和定期检查的属性 





    public JwtAuthenticationStateProvider(ILoggerFactory loggerFactory, ProtectedLocalStorage storage,
        JwtTokenGenerator tokens, AuthService auth, UserAuthSnapshotService snapshots,
        CurrentUserContext current, SessionInvalidator invalidator, IJSRuntime js) : base(loggerFactory)
    {
        this.storage = storage; this.tokens = tokens; this.auth = auth; this.snapshots = snapshots;
        this.current = current; 
        this.invalidator = invalidator;
        //Provider  不是 Circuit 本身，而是属于这个 Circuit 的一个服务对象。
        this.js = js;
        logger = loggerFactory.CreateLogger<JwtAuthenticationStateProvider>();
        reference = DotNetObjectReference.Create(this);
        //申明JS要回调哪个 C# 对象
        invalidator.Invalidated += OnInvalidated;
        //把收到通知后的执行方法登记方法组中
        AuthenticationStateChanged += OnStateChanged;
        /*
         * 父类在这个函数里面添加了一个定时检查的方法具体如下，所以实现了定时检查功能
      AuthenticationStateChanged += authenticationStateTask =>
        {
    // 取消旧的复检循环
    _loopCancellationTokenSource?.Cancel();
    _loopCancellationTokenSource?.Dispose();

    // 为新循环创建取消控制器
    _loopCancellationTokenSource = new CancellationTokenSource();

    // 根据新的认证状态，启动“异步”复检 RevalidationLoop这个就是关键的  
    _ = RevalidationLoop(
        authenticationStateTask,
        _loopCancellationTokenSource.Token);
        };

         ① 改成匿名
            ↓ 发出“状态变了”的通知
          执行 OnStateChanged
            ↓
         ② 也改成匿名
        当 Provider 的认证状态发生变化时，自动调用 OnStateChanged，把新的身份同步到 CurrentUserContext
        */
        SetPrincipal(Anonymous);
    }

  private void OnInvalidated(Guid id)
    //准备一个收到已经失效ID后执行的方法。
    {
        if (current.Principal.FindFirstValue("sub") == id.ToString()) SetPrincipal(Anonymous);
    }


    private void SetPrincipal(ClaimsPrincipal principal)
    {
        current.Set(principal);
        SetAuthenticationState(Task.FromResult(new AuthenticationState(principal)));
        /*
          AuthenticationState 把身份包装成 Blazor 认证状态
         SetAuthenticationState(stateTask) 更新 Provider 状态，并发送变化通知,
        并且将里面的stateTask发送给ValidateAuthenticationStateAsync
         
         ClaimsPrincipal 是 .NET 提供的类，用来表示当前操作的用户身份。
         ClaimsPrincipal：表示用户
            └── ClaimsIdentity：这个用户的一份身份
                ├── AuthenticationType：认证类型
                └── Claims：身份中的声明
                    ├── sub：用户 ID
                    ├── name：用户名
                    └── sst：安全戳
         
         
         */

    }

    //是当管理员修改用户状态后，正在登录的用户进行下线功能  




    private async void OnStateChanged(Task<AuthenticationState> task)
    {
        try { current.Set((await task).User); }
        catch (Exception ex) { logger.LogWarning(ex, "Authentication state failed"); current.Set(Anonymous); }
    }


    public async Task SynchronizeAsync()
    {
        try { await js.InvokeVoidAsync("authSession.withLock", reference, nameof(SynchronizeStorageAsync)); }
        catch (JSDisconnectedException) { }
        catch (JSException ex) { logger.LogWarning(ex, "Browser session synchronization failed"); SetPrincipal(Anonymous); throw new AppException("无法访问安全会话存储，请使用 localhost 或 HTTPS 并允许浏览器存储。"); }
    }

    [JSInvokable]
    public async Task SynchronizeStorageAsync()
    {
        try
        {
            var result = await storage.GetAsync<TokenPair>(StorageKey);
            var pair = result.Success ? result.Value : null;
            if (pair is null) { SetPrincipal(Anonymous); initialized = true; return; }
            var principal = await tokens.ValidateAsync(pair.AccessToken);
            if (principal is not null && await snapshots.GetAsync(principal) is null)
            {
                await storage.DeleteAsync(StorageKey); SetPrincipal(Anonymous); initialized = true; return;
            }
            // Another tab changed account: don't let this circuit execute as the old account.
            if (initialized && current.Principal.Identity?.IsAuthenticated == true && principal is not null &&
                current.Principal.FindFirstValue("sub") != principal.FindFirstValue("sub"))
            {
                SetPrincipal(Anonymous); return;
            }
            if (principal is null || pair.AccessExpiresAtUtc <= DateTime.UtcNow.AddMinutes(3))
            {
                pair = await auth.RefreshAsync(pair.RefreshToken);
                if (pair is null) { await storage.DeleteAsync(StorageKey); SetPrincipal(Anonymous); initialized = true; return; }
                await storage.SetAsync(StorageKey, pair);
                principal = await tokens.ValidateAsync(pair.AccessToken);
            }
            if (principal is null || await snapshots.GetAsync(principal) is null) { SetPrincipal(Anonymous); initialized = true; return; }
            SetPrincipal(principal); initialized = true;
        }
        catch (Exception ex) when (ex is CryptographicException or JsonException)
        {
            await storage.DeleteAsync(StorageKey); SetPrincipal(Anonymous); initialized = true;
        }
    }

    // Login is deliberately not a JS-invokable credential API.
    public async Task LoginAsync(string userName, string password)
    {
        var pair = await auth.LoginAsync(userName, password);
        // Login storage writes also use the same cross-tab lock.
        pendingLogin = pair;
        try { await js.InvokeVoidAsync("authSession.withLock", reference, nameof(StoreLoginAsync)); }
        catch (JSException ex) { logger.LogWarning(ex, "Failed to store browser login session"); throw; }
        finally { pendingLogin = null; }
    }
    private TokenPair? pendingLogin;
    [JSInvokable]
    public async Task StoreLoginAsync()
    {
        var pair = pendingLogin ?? throw new AppException("没有待保存的登录状态。");
        var principal = await tokens.ValidateAsync(pair.AccessToken);
        if (principal is null || await snapshots.GetAsync(principal) is null) throw new AppException("登录已失效，请重试。");
        await storage.SetAsync(StorageKey, pair); SetPrincipal(principal); initialized = true;
    }

    public async Task LogoutAsync() => await js.InvokeVoidAsync("authSession.withLock", reference, nameof(LogoutStorageAsync));
    [JSInvokable]
    public async Task LogoutStorageAsync()
    {
        var result = await storage.GetAsync<TokenPair>(StorageKey);
        if (result.Success && result.Value is not null) await auth.LogoutAllAsync(result.Value.RefreshToken);
        await storage.DeleteAsync(StorageKey); SetPrincipal(Anonymous);
    }


    // 在用户进行页面交互时，检查当前登录身份是否仍然有效；如果失效，就将当前会话设为未登录。
    public async Task CheckActivityAsync()
    {
        if (current.Principal.Identity?.IsAuthenticated != true || DateTime.UtcNow - lastChecked < TimeSpan.FromSeconds(30)) return;
                lastChecked = DateTime.UtcNow;
        // 记录本次检查的时间
        if (await snapshots.GetAsync(current.Principal) is null) SetPrincipal(Anonymous);
        // 检查当前身份是否仍有效，失效了设置为匿名
    }




    protected override void Dispose(bool disposing)
    {
        invalidator.Invalidated -= OnInvalidated;
        AuthenticationStateChanged -= OnStateChanged;
        reference.Dispose();
        base.Dispose(disposing);
    }
}

public sealed class AuthCircuitHandler(JwtAuthenticationStateProvider provider) : CircuitHandler
{
    public override Func<CircuitInboundActivityContext, Task> CreateInboundActivityHandler(
        Func<CircuitInboundActivityContext, Task> next)
        //框架把它接入电路处理流程后，浏览器发来相关交互活动时，就会执行：
        /*
         浏览器点击按钮，事件发送到服务器
                    ↓
        进入注册好的电路活动处理流程
                    ↓
        AuthCircuitHandler 先调用 CheckActivityAsync()
                    ↓
        再调用 next(context)，继续后面的处理*/
        => async context => { await provider.CheckActivityAsync(); await next(context); };
}
