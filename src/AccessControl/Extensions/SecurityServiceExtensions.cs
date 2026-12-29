using AccessControl.Security;
using AccessControl.Services;
using Microsoft.AspNetCore.Authentication.JwtBearer;
//提供 JWT Bearer 认证处理器与令牌签名/验证参数。

using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.EntityFrameworkCore;
using Microsoft.IdentityModel.Tokens;
using System.Security.Cryptography;
using System.Text;  // 提供密码学安全的随机数生成器（RandomNumberGenerator）以及 UTF-8 字节编码转换。  
using static System.Net.WebRequestMethods;
using File = System.IO.File;

namespace AccessControl.Extensions;

public static class SecurityServiceExtensions
{
    public static string EnsureAppDataDirectory(this WebApplicationBuilder builder)
     //拼接出项目根目录下的 App_Data 路径并确保文件夹存在（已存在则直接跳过），随后把 dataPath 字符串交给下一步使用。
    {
        var dataPath = Path.Combine(builder.Environment.ContentRootPath, "App_Data");
        Directory.CreateDirectory(dataPath);
        return dataPath;
    }

    public static IServiceCollection AddAccessControlSecurity(
        this IServiceCollection services,
        IConfiguration configuration,
        IHostEnvironment environment,
        string dataPath)
    //接收 DI 容器 services、配置 configuration、环境变量 environment 以及第 1 步产出的 dataPath
    {
        var jwt = ResolveAndValidateJwtSettings(configuration, environment, dataPath);
        services.AddSingleton(jwt);
        //把校验合格的 JwtSettings 放进 DI 容器作为全局单例，供后续签发 Token 和验签共用。

        services.AddDataProtection() //启用加密服务，就是服务器-浏览器-服务器，类似JWT但是里面的内容全是被加密无法看到，只有到服务器里才能解密查看  
            .SetApplicationName("AccessControl")
            .PersistKeysToFileSystem(new DirectoryInfo(Path.Combine(dataPath, "keys")));
        //配置 ASP.NET Core 数据保护系统，把主加密密钥环持久化到 App_Data/keys 并固定应用名为 "AccessControl"。
        //这样服务器重启后，仍能正常解密用户浏览器 ProtectedLocalStorage 里缓存的加密 JWT，避免重启导致全员掉线。

        services.AddAuthentication(JwtBearerDefaults.AuthenticationScheme)
            .AddJwtBearer(options =>
            //告诉 ASP.NET Core，“以后凡是需要验证用户身份（[Authorize]）的地方，
            //默认都去 HTTP 请求头里找 Bearer <JWT>，并按照下面 options 里的规矩来校验。”
            {
                options.MapInboundClaims = false;
                //禁用微软历史遗留的 Claim 名称自动映射。
                options.TokenValidationParameters = new TokenValidationParameters
                {
                    ValidateIssuer = true,
                    ValidIssuer = jwt.Issuer,
                    ValidateAudience = true,
                    ValidAudience = jwt.Audience,
                    ValidateLifetime = true,
                    RequireExpirationTime = true,
                    ValidateIssuerSigningKey = true,
                    RequireSignedTokens = true,
                    IssuerSigningKey = new SymmetricSecurityKey(Encoding.UTF8.GetBytes(jwt.SigningKey)),
                    ValidAlgorithms = [SecurityAlgorithms.HmacSha256],
                    ClockSkew = TimeSpan.Zero,
                    NameClaimType = "name",
                    RoleClaimType = "role" //指定用户名与角色字段
                };

                options.Events = new JwtBearerEvents //事件回调拦截器
                //当 JWT 的基础验证通过后，请执行这里的代码。
                /*| 成员 | 含义 | 在当前项目中的例子 |
                | ---| ---| ---|
                | `context.Principal` | 从 JWT 中解析出来的用户身份及声明 | 用户 ID、用户名、安全戳、过期时间 |
                | `context.SecurityToken` | 已通过基础验证的令牌对象 | 令牌的签发者、有效期等信息 |
                | `context.HttpContext` | 当前 HTTP 请求的上下文 | 请求地址、请求头、响应、请求服务容器 |
                | `context.Options` | 当前 JWT Bearer 认证配置 | 签名密钥、签发者、接收者等验证设置 |
                | `context.Scheme` | 当前认证方案 | 本项目默认的 `Bearer` |
                | `context.Fail(...)` | 将此次认证标记为失败的方法 | 安全戳失效时拒绝旧 JWT |
                */
                {
                    OnTokenValidated = async context =>
                    {
                        var snapshots = context.HttpContext.RequestServices.GetRequiredService<UserAuthSnapshotService>();
                        //获取了调用这个请求的时候当前用户的所有信息，并且和redis里面的安全戳进行了对比
                        var subject = context.Principal is null ? null : await snapshots.GetAsync(context.Principal);
                        if (subject is null || !AccessHours.Allows(subject))
                        //
                        {
                            context.Fail("Session revoked");
                            return;
                        }

                        context.HttpContext.RequestServices
                            .GetRequiredService<CurrentUserContext>()
                            .Set(context.Principal!);
                    }
                };
            });

        // 注册必须在容器 Build 前完成，不能放在运行时执行的 AddJwtBearer(options => ...) 内。
        services.AddAuthorizationBuilder()
            .SetFallbackPolicy(new AuthorizationPolicyBuilder().RequireAuthenticatedUser().Build());
        //注册授权构建起 
        services.AddSingleton<IAuthorizationPolicyProvider, PermissionPolicyProvider>();
        //注册单列授权策略定义在范围
        services.AddScoped<IAuthorizationHandler, PermissionHandler>();
        services.AddScoped<IAuthorizationHandler, UserResourceHandler>();
        services.AddScoped<IAuthorizationHandler, SessionHandler>();
        services.AddScoped<IAuthorizationHandler, UserActionHandler>();

        return services;
    }

    private static JwtSettings ResolveAndValidateJwtSettings(
        IConfiguration configuration,
        IHostEnvironment environment,
        string dataPath)
    {
        var jwt = configuration.GetSection("Jwt").Get<JwtSettings>() ?? new();
        //从 appsettings.json / 环境变量绑定 Jwt 节点
        if (string.IsNullOrWhiteSpace(jwt.SigningKey))
        //判断一个字符串是否“没有实际内容”
        {
            if (!environment.IsDevelopment())
                //当前应用程序所处的运行环境（宿主环境）信息
                throw new InvalidOperationException("生产环境必须配置 Jwt__SigningKey（至少 32 字节随机密钥）。");

            var keyPath = Path.Combine(dataPath, "jwt-signing.key");
            if (!File.Exists(keyPath))
                File.WriteAllText(keyPath, Convert.ToBase64String(RandomNumberGenerator.GetBytes(48)));
            //在本地自动生成GetBytes(48)生成 48 个字节（384 位） 的随机二进制数据（byte[] 数组）一个高强度的随机安全密钥（andomNumberGenerator），转换成文本格式后写入指定文件中
            //Convert.ToBase64String   48 个二进制字节编码成 Base64 字符串
            jwt.SigningKey = File.ReadAllText(keyPath).Trim();
        }

        if (Encoding.UTF8.GetByteCount(jwt.SigningKey) < 32
            || jwt.AccessTokenMinutes is < 5 or > 60
            || jwt.RefreshTokenDays is < 1 or > 30)
        {
            throw new InvalidOperationException("JWT 配置无效：密钥至少 32 字节，访问令牌 5～60 分钟，刷新令牌 1～30 天。");
        }
        //这一步是吧JWT的配置给配置好了
        return jwt;
    }
}
