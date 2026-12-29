using AccessControl.Data;
using AccessControl.Security;
using AccessControl.Services;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using StackExchange.Redis;

namespace AccessControl.Extensions;

public static class ApplicationServiceExtensions
{
    public static IServiceCollection AddAccessControlCoreServices(
        this IServiceCollection services,
        IConfiguration configuration)
    {
        services.AddDbContextFactory<AuthDbContext>(options =>
            options.UseSqlite(configuration.GetConnectionString("AuthDatabase")));
        //配置数据库，可以用数据库工厂   
        services.AddSingleton<IConnectionMultiplexer>(_ => {
            var options = ConfigurationOptions.Parse(configuration.GetConnectionString("Redis")
                ?? throw new InvalidOperationException("缺少 ConnectionStrings:Redis。"));
            options.BacklogPolicy = BacklogPolicy.FailFast;
            return ConnectionMultiplexer.Connect(options);
        });
        //配置Redis只能用单列，因为他就是一个单列去弄
        services.AddSingleton<RedisSecurityStampCache>();
      


        // 无状态 / 线程安全的全局协调与安全基础服务
        services.AddSingleton<MutationGate>();
        services.AddSingleton<SessionInvalidator>();
        //声明这个是单列的目的是为了作为通知器，可以共享里面的订阅号  
        services.AddSingleton<UserAuthSnapshotService>();
        services.AddSingleton<JwtTokenGenerator>();// 注册JWT的构造器 
        services.AddSingleton<IPasswordHasher<SysUser>, PasswordHasher<SysUser>>();
      

        // 请求 / Blazor 业务服务
        services.AddScoped<AuthService>();
        services.AddScoped<CurrentUserContext>();
        services.AddScoped<AppAuthorizer>();
        services.AddScoped<AttributeRules>();
        services.AddScoped<AttributeManagementService>();
        services.AddScoped<UserManagementService>();
        services.AddScoped<RoleManagementService>();

        return services;
    }
}
