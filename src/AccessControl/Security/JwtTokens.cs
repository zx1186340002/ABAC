using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using AccessControl.Data;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

namespace AccessControl.Security;

public sealed class JwtSettings
{
    public string Issuer { get; set; } = "AccessControl";
    public string Audience { get; set; } = "AccessControl";
    public string SigningKey { get; set; } = "";
    public int AccessTokenMinutes { get; set; } = 15;
    public int RefreshTokenDays { get; set; } = 7;
}

public sealed record TokenPair(string AccessToken, //访问令牌
    string RefreshToken, //刷新令牌
    DateTime AccessExpiresAtUtc); //JWT过期时间
//自定义引用类型，编译器生成构造函数和属性

public sealed class JwtTokenGenerator(JwtSettings settings, IOptionsMonitor<JwtBearerOptions> bearer)
{
    private readonly JsonWebTokenHandler handler = new() { MapInboundClaims = false };
    //JWT的处理工具 验证 JWT 并生成身份对象时，要不要转换 Claim 的类型名称。
    public TokenPair Create(SysUser user, string refreshToken)
    {
        var now = DateTime.UtcNow;
        var expires = now.AddMinutes(settings.AccessTokenMinutes);
        var jwt = handler.CreateToken(new SecurityTokenDescriptor {
            Issuer = settings.Issuer, Audience = settings.Audience, IssuedAt = now, NotBefore = now, Expires = expires,
            Subject = new ClaimsIdentity([new Claim("sub", user.Id.ToString()), new Claim("name", user.UserName),
                new Claim("sst", user.SecurityStamp), new Claim("jti", Guid.NewGuid().ToString("N"))]),
            SigningCredentials = new SigningCredentials(new SymmetricSecurityKey(Encoding.UTF8.GetBytes(settings.SigningKey)), SecurityAlgorithms.HmacSha256)
        });
        return new(jwt, refreshToken, expires);
    }

    public async Task<ClaimsPrincipal?> ValidateAsync(string? jwt)
        //解析JWT里面的令牌
    {
        if (string.IsNullOrWhiteSpace(jwt)) return null;
        // Exactly the same validation parameters used by AddJwtBearer.
        var result = await handler.ValidateTokenAsync(jwt,
            bearer.Get(JwtBearerDefaults.AuthenticationScheme).TokenValidationParameters);
        //第一个输入 jwt ，第二个 验证 JWT 要遵守的规则
        /*输出：
         TokenValidationResult
        ├── IsValid：是否验证成功
        ├── ClaimsIdentity：验证后得到的一份身份
        ├── Exception：失败原因
        └── ……
         */
        return result.IsValid ? new ClaimsPrincipal(result.ClaimsIdentity) : null;
        /*
         * 这构造函数是直接把ClaimsIdentity放入Identities集合里面了  
         | 属性 | 含义 |
         |---|---|  
         | `IsValid` | 是否验证成功 |
         | `ClaimsIdentity` | 从验证通过的令牌创建出的身份 |
         | `Exception` | 验证失败的原因 |
         | `SecurityToken` | 验证得到的令牌对象 |
         | `Issuer` | 令牌中的签发者 |
        */
    }

    public static string NewRefreshToken() => Base64UrlEncoder.Encode(RandomNumberGenerator.GetBytes(48));
    //这个是针对刷新令牌使用的一个编码和Hash，进行这两个转换后存储在数据库中，数据库保存的有对应的过期时间等信息
    public static string Hash(string token) => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(token)));
}
