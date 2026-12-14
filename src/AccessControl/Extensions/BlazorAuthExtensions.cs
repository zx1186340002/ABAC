using AccessControl.Security;
using Microsoft.AspNetCore.Components.Authorization;
using Microsoft.AspNetCore.Components.Server.Circuits;
using Microsoft.AspNetCore.Components.Server.ProtectedBrowserStorage;

namespace AccessControl.Extensions;

public static class BlazorAuthExtensions
{
    public static IServiceCollection AddAccessControlBlazor(this IServiceCollection services)
    {
        services.AddRazorComponents()
            .AddInteractiveServerComponents();
        //配置交互和Copmonents组件的

        services.AddCascadingAuthenticationState();
        //框架替你订阅 Provider 的事件，有了这个才能改变之后实现

        services.AddScoped<ProtectedLocalStorage>();
        //把 ProtectedLocalStorage 注册到 DI 容器，
        //让组件或服务可以通过注入，读写浏览器中经过加密保护的本地数据

        services.AddScoped<JwtAuthenticationStateProvider>();
        //这个表示的是范围，所以每创造一个Critical就会有一个对应的Jwt
        services.AddScoped<AuthenticationStateProvider>(sp =>
            sp.GetRequiredService<JwtAuthenticationStateProvider>());
        //当代码需要 AuthenticationStateProvider 时，
        //让 DI 返回已经注册的 JwtAuthenticationStateProvider 实例

        services.AddScoped<CircuitHandler, AuthCircuitHandler>();
        //“处理 Circuit 时，请把我这个 AuthCircuitHandler 也用上。”
        //检查当前账号是否能登录  
        return services;
    }
}