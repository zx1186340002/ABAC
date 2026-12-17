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

public sealed record TokenPair(string AccessToken, string RefreshToken, DateTime AccessExpiresAtUtc);

public sealed class JwtTokenGenerator(JwtSettings settings, IOptionsMonitor<JwtBearerOptions> bearer)
{
    private readonly JsonWebTokenHandler handler = new() { MapInboundClaims = false };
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
    {
        if (string.IsNullOrWhiteSpace(jwt)) return null;
        // Exactly the same validation parameters used by AddJwtBearer.
        var result = await handler.ValidateTokenAsync(jwt,
            bearer.Get(JwtBearerDefaults.AuthenticationScheme).TokenValidationParameters);
        return result.IsValid ? new ClaimsPrincipal(result.ClaimsIdentity) : null;
    }

    public static string NewRefreshToken() => Base64UrlEncoder.Encode(RandomNumberGenerator.GetBytes(48));
    public static string Hash(string token) => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(token)));
}
