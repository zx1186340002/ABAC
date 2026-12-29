using System.Globalization;
using System.Linq.Expressions;
using AccessControl.Data;
using Microsoft.EntityFrameworkCore;

namespace AccessControl.Security;

public static class AccessHours
{
    // 保留原属性键兼容已有数据；时段统一按北京时间解释。
    public const string Key = "AccessUtcHours";
    public const string AllDay = "00:00-24:00";

    // 直接把字符串"8:00-12:00"用来判断并且输出start8：00 end为12：00
    private static bool Parse(string value, out int start, out int end)
    {
        start = end = 0;
        var parts = value.Split('-');
        return parts.Length == 2 && Minute(parts[0], out start) && Minute(parts[1], out end)
            && start < end;
    }

    public static bool Minute(string value, out int minute)
    {
        minute = 0;
        if (int.TryParse(value, out var hour) && hour is >= 0 and <= 24) { minute = hour * 60; return true; }
        if (value == "24:00") { minute = 1440; return true; }
        if (!TimeOnly.TryParseExact(value, "HH:mm", CultureInfo.InvariantCulture, DateTimeStyles.None, out var time)) return false;
        minute = time.Hour * 60 + time.Minute;
        return true;
    }

    public static bool IsValid(string value) => Parse(value, out _, out _);

    public static string Normalize(string value) => Parse(value.Trim(), out var start, out var end)
        ? $"{start / 60:D2}:{start % 60:D2}-{end / 60:D2}:{end % 60:D2}" : value.Trim();

    public static bool Allows(IEnumerable<string> values, DateTime utcNow)
    {
        var ranges = values.ToArray();
        //将时段集合转换成数组
        //调用方传入 UTC，北京时间固定为 UTC+8，不依赖服务器本地时区。
        var beijingNow = utcNow.AddHours(8);
        var minute = beijingNow.Hour * 60 + beijingNow.Minute;
        //ranges.Any(...)当前时间至少落在一个合法时段内，就满足这个条件
        return ranges.Length > 0 && ranges.All(IsValid) && ranges.Any(value => {
            Parse(value, out var start, out var end);
            return minute >= start && minute < end;
        });
    }

    public static bool Allows(UserAuthSnapshot subject) =>
        subject.Attributes.TryGetValue(Key, out var values) && Allows(values, DateTime.UtcNow);
    //把里面的时间属性都给弄出来了  
}

public sealed class AttributeRules(IDbContextFactory<AuthDbContext> factory)
{
    public async Task<Expression<Func<SysUser, bool>>> DataScopeAsync(UserAuthSnapshot subject, string permission)
    {
        var filter = UserDataScope.Filter(subject, permission);
        if (subject.IsSuperAdmin) return filter;
        var codes = subject.Roles.Where(r => r.Permissions.Contains(permission) && r.Scope == DataScope.SubjectAttributes)
            .Select(r => r.ScopeAttributeCode).Where(c => c != "").Distinct().ToArray();
        if (codes.Length == 0) return filter;
        await using var db = await factory.CreateDbContextAsync();
        var definitions = await db.AttributeDefinitions.AsNoTracking().Where(d => codes.Contains(d.Code)).ToListAsync();
        foreach (var definition in definitions)
            filter = Combine(filter, Match(subject, definition));
        return filter;
    }

    private static Expression<Func<SysUser, bool>> Match(UserAuthSnapshot subject, SysAttributeDefinition definition)
    {
        var configured = AccessControl.Services.AttributeManagementService.Options(definition);
        var allowed = subject.Attributes.TryGetValue(definition.Code, out var values)
            ? values.Where(v => configured.Contains(v, StringComparer.Ordinal)).ToArray() : [];
        var target = definition.TargetKey;
        if (target == "") return user => allowed.Length > 0;
        return user => user.Attributes.Any(a => a.AttrKey == target && allowed.Contains(a.AttrValue));
    }

    private static Expression<Func<SysUser, bool>> Combine(Expression<Func<SysUser, bool>> left, Expression<Func<SysUser, bool>> right)
    {
        var body = new ReplaceParameter(right.Parameters[0], left.Parameters[0]).Visit(right.Body)!;
        return Expression.Lambda<Func<SysUser, bool>>(Expression.OrElse(left.Body, body), left.Parameters);
    }
    private sealed class ReplaceParameter(ParameterExpression from, ParameterExpression to) : ExpressionVisitor
    {
        protected override Expression VisitParameter(ParameterExpression node) => node == from ? to : base.VisitParameter(node);
    }
}
