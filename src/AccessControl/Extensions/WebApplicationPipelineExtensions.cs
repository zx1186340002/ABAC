using AccessControl.Components;
using AccessControl.Security;
using AccessControl.Services;

namespace AccessControl.Extensions;

public static class WebApplicationPipelineExtensions
{
    public static WebApplication UseAccessControlPipeline(this WebApplication app)
    {
        if (!app.Environment.IsDevelopment())
        {
            app.UseExceptionHandler("/error"); // 请求发生未处理异常时，统一处理
            app.UseHsts();                     // 告诉浏览器：一段时间内只使用 HTTPS，因为HTTPS的证件更安全
            app.UseHttpsRedirection();         // 收到 HTTP 请求时，重定向到 HTTPS
        }

        app.Use(async (context, next) =>
        {
            context.Response.Headers["X-Content-Type-Options"] = "nosniff";
            context.Response.Headers["Referrer-Policy"] = "same-origin";
            await next();
        });//这个添加了两个请求头

        app.UseAuthentication();
        app.UseAuthorization();
        app.UseAntiforgery();
        //以上都是HTTP请求进行认证 → 授权 → 执行目标端点
        
        return app;
    }

    public static WebApplication MapAccessControlEndpoints(this WebApplication app)
    {
        app.MapStaticAssets().AllowAnonymous();

        app.MapGet("/health", () => Results.Ok(new { status = "ok", database = "SQLite" })).AllowAnonymous();
        app.MapGet("/error", () => Results.Problem("请求失败，请稍后重试。")).AllowAnonymous();

        // Optional REST example: Blazor pages never call this endpoint.
        app.MapGet("/api/me", async (CurrentUserContext current, UserAuthSnapshotService snapshots) =>
        {
            var user = await snapshots.GetAsync(current.Principal);
            return user is null
                ? Results.Unauthorized()
                : Results.Ok(new { user.Id, user.UserName, user.DepartmentCode });
        }).RequireAuthorization();//用户登录的身份真 


        app.MapRazorComponents<App>()
            .AddInteractiveServerRenderMode()
            .AllowAnonymous();
        //Blazor 页面接入网站，支持服务器交互模式，并允许用户在尚未登录时加载这些页面入口。

        return app;
    }
}
