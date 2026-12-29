using System.Text.Json;
using System.Text.RegularExpressions;
using AccessControl.Data;
using AccessControl.Security;
using Microsoft.EntityFrameworkCore;

namespace AccessControl.Services;

public sealed record AttributeDefinitionRow(Guid Id, string Code, string Name, string[]? Options = null, string TargetKey = "");

public sealed class AttributeManagementService(IDbContextFactory<AuthDbContext> factory, AppAuthorizer authorizer,
    MutationGate gate, UserAuthSnapshotService snapshots, SessionInvalidator invalidator)
{
    public const string ManagePermission = "attribute:manage";
    public const string SelfTarget = "$self";
    public const int MaxTimeRanges = 8, MaxValues = 8, MaxDepartments = MaxValues;
    public static string[] Options(SysAttributeDefinition definition) => JsonSerializer.Deserialize<string[]>(definition.OptionsJson) ?? [];
    private static AttributeDefinitionRow Row(SysAttributeDefinition a) => new(a.Id, a.Code, a.Name, Options(a), a.TargetKey);

    public async Task<List<AttributeDefinitionRow>> DefinitionsAsync()
    {
        await authorizer.RequireAsync(ManagePermission);
        await using var db = await factory.CreateDbContextAsync();
        return (await db.AttributeDefinitions.AsNoTracking().Where(a => a.Code != AccessHours.Key).OrderBy(a => a.Name).ToListAsync()).Select(Row).ToList();
    }

    public async Task<AttributeInput[]> GetAsync(Guid userId)
    {
        await authorizer.RequireAsync(ManagePermission);
        await using var db = await factory.CreateDbContextAsync();
        await authorizer.RequireAsync("user:view");
        var user = await db.Users.AsNoTracking().Include(u => u.Attributes).SingleOrDefaultAsync(u => u.Id == userId)
            ?? throw new AppException("用户不存在。");
        await authorizer.RequireResourceAsync("user:view", user);
        return await db.UserAttributes.Where(a => a.UserId == userId).OrderBy(a => a.AttrKey)
            .Select(a => new AttributeInput(a.AttrKey, a.AttrValue)).ToArrayAsync();
    }

    public async Task<int> RemovedValueUsersAsync(Guid id, string[] values)
    {
        await authorizer.RequireAsync(ManagePermission);
        await using var db = await factory.CreateDbContextAsync();
        var code = await db.AttributeDefinitions.Where(d => d.Id == id).Select(d => d.Code).SingleAsync();
        values = values.Select(v => v.Trim()).ToArray();
        return await db.UserAttributes.Where(a => a.AttrKey == code && !values.Contains(a.AttrValue)).Select(a => a.UserId).Distinct().CountAsync();
    }

    // 页面只提交名称；内部键自动生成，已有属性通过 Id 保持关联。
    public async Task SaveDefinitionAsync(Guid? id, string name, string[] options, string targetKey = "", bool confirmRemoval = false)
    {
        name = name.Trim(); targetKey = targetKey.Trim();
        ValidateDefinitionField("Name", name);
        options = ValidateOptions(options);
        using var lease = await gate.EnterAsync();
        var subject = await authorizer.RequireAsync(ManagePermission);
        await using var db = await factory.CreateDbContextAsync();
        await using var tx = await db.Database.BeginTransactionAsync();
        var definition = id is null ? new SysAttributeDefinition { Code = $"ATTR_{Guid.NewGuid():N}" }
            : await db.AttributeDefinitions.SingleOrDefaultAsync(a => a.Id == id) ?? throw new AppException("属性不存在。");
        var code = definition.Code;
        ValidateDefinitionField("Code", code);
        if (targetKey == SelfTarget) targetKey = code;
        var names = await db.AttributeDefinitions.Where(a => a.Id != id).Select(a => a.Name).ToListAsync();
        if (names.Any(existing => string.Equals(existing.Trim(), name, StringComparison.OrdinalIgnoreCase)))
            throw new AppException("属性名称已存在，请使用其他名称。", "Name");
        if (await db.AttributeDefinitions.AnyAsync(a => a.Code == code && a.Id != id)) throw new AppException("属性编码已存在。", "Code");
        if (targetKey == AccessHours.Key || (targetKey != "" && targetKey != code && !await db.AttributeDefinitions.AnyAsync(d => d.Code == targetKey)))
            throw new AppException("请选择有效的目标属性。", "TargetKey");
        var removed = db.UserAttributes.Where(a => a.AttrKey == code && !options.Contains(a.AttrValue));
        if (!confirmRemoval && await removed.AnyAsync()) throw new AppException("删除的选项仍被用户使用，请确认同步移除用户的对应值。", "Options");
        var existing = await db.UserAttributes.AsNoTracking().Where(a => a.AttrKey == code).ToListAsync();
        var affected = existing.Where(a => !options.Contains(a.AttrValue)).Select(a => a.UserId).ToHashSet();
        // 先移除已确认失效的值，再更新定义，最后分配新值；全部位于同一事务。
        await removed.ExecuteDeleteAsync();
        definition.Name = name;
        definition.TargetKey = targetKey; definition.OptionsJson = JsonSerializer.Serialize(options);
        if (id is null) db.AttributeDefinitions.Add(definition);
        await db.SaveChangesAsync();
        var users = await db.Users.ToListAsync();
        foreach (var admin in users.Where(u => u.IsSuperAdmin))
            foreach (var value in options.Where(v => !existing.Any(a => a.UserId == admin.Id && a.AttrValue == v)))
            {
                db.UserAttributes.Add(new SysUserAttribute { UserId = admin.Id, AttrKey = code, AttrValue = value });
                affected.Add(admin.Id);
            }
        foreach (var user in users.Where(u => affected.Contains(u.Id))) user.RecordUpdated(subject.Id, subject.UserName);
        await db.SaveChangesAsync(); await tx.CommitAsync();
        foreach (var user in users) await snapshots.RemoveAsync(user.Id, user.SecurityStamp);
    }

    public async Task DeleteDefinitionAsync(Guid id)
    {
        using var lease = await gate.EnterAsync();
        var subject = await authorizer.RequireAsync(ManagePermission);
        await using var db = await factory.CreateDbContextAsync();
        await using var tx = await db.Database.BeginTransactionAsync();
        var definition = await db.AttributeDefinitions.SingleOrDefaultAsync(d => d.Id == id) ?? throw new AppException("属性不存在。");
        if (definition.Code == AccessHours.Key) throw new AppException("访问时间不能删除。");
        if (await db.Roles.AnyAsync(r => r.ScopeAttributeCode == definition.Code)
            || await db.AttributeDefinitions.AnyAsync(d => d.Id != id && d.TargetKey == definition.Code))
            throw new AppException("该属性正在被角色或其他规则引用，请先解除引用。");
        var affected = await db.Users.Where(u => u.Attributes.Any(a => a.AttrKey == definition.Code)).ToListAsync();
        foreach (var user in affected) user.RecordUpdated(subject.Id, subject.UserName);
        await db.UserAttributes.Where(a => a.AttrKey == definition.Code).ExecuteDeleteAsync();
        db.AttributeDefinitions.Remove(definition);
        await db.SaveChangesAsync(); await tx.CommitAsync();
        foreach (var user in await db.Users.AsNoTracking().ToListAsync()) await snapshots.RemoveAsync(user.Id, user.SecurityStamp);
    }

    public async Task SaveAsync(Guid userId, AttributeInput[] attributes)
    {
        using var lease = await gate.EnterAsync();
        var subject = await authorizer.RequireAsync(ManagePermission);
        if (userId == subject.Id) throw new AppException("不能修改自己的授权属性或访问时间，请由其他有权限的管理员操作。");
        await authorizer.RequireUserActionAsync("edit-attributes", userId);
        await using var db = await factory.CreateDbContextAsync();
        await using var tx = await db.Database.BeginTransactionAsync();
        await authorizer.RequireAsync("user:view");
        var user = await db.Users.Include(u => u.Attributes).SingleOrDefaultAsync(u => u.Id == userId) ?? throw new AppException("用户不存在。");
        await authorizer.RequireResourceAsync("user:view", user);
        if (user.IsSuperAdmin && !subject.IsSuperAdmin) throw new AppException("只有超级管理员可以修改超级管理员的属性。");
        attributes = await ValidateAsync(db, attributes, user.IsSuperAdmin);
        var existing = await db.UserAttributes.Where(a => a.UserId == userId).Select(a => new AttributeInput(a.AttrKey, a.AttrValue)).ToArrayAsync();
        if (existing.ToHashSet().SetEquals(attributes)) return;
        user.RecordUpdated(subject.Id, subject.UserName);
        foreach (var attribute in user.Attributes) db.Entry(attribute).State = EntityState.Detached;
        user.Attributes.Clear();
        await db.UserAttributes.Where(a => a.UserId == userId).ExecuteDeleteAsync();
        db.UserAttributes.AddRange(attributes.Select(a => new SysUserAttribute { UserId = userId, AttrKey = a.Key, AttrValue = a.Value }));
        var old = await UserManagementService.RotateAsync(db, user);
        await db.SaveChangesAsync(); await tx.CommitAsync();
        await snapshots.RemoveAsync(userId, old); invalidator.Publish(userId);
    }

    public static string[] ValidateOptions(string[] values)
    {
        values = values.Select(v => v.Trim()).ToArray();
        if (values.Length is < 1 or > MaxValues || values.Any(v => v.Length is < 1 or > 128))
            throw new AppException("请填写 1～8 个非空值，每个值最多 128 字符。", "Options");
        if (values.Distinct(StringComparer.Ordinal).Count() != values.Length) throw new AppException("属性值不能重复。", "Options");
        return values;
    }

    public static void ValidateDefinitionField(string field, string value)
    {
        value = value.Trim();
        var error = field switch {
            "Code" when !Regex.IsMatch(value, @"\A[A-Za-z][A-Za-z0-9_]{0,63}\z") => "属性键须以英文字母开头，由 1～64 位字母、数字或下划线组成。",
            "Code" when value.Equals(AccessHours.Key, StringComparison.OrdinalIgnoreCase) => "访问时间是必需的内置属性，不能重新定义。",
            "Name" when value.Length is < 1 or > 64 => "属性名称必填，长度为 1～64 字符。",
            _ => null
        };
        if (error is not null) throw new AppException(error, field);
    }

    internal static async Task<AttributeInput[]> ValidateAsync(AuthDbContext db, AttributeInput[] attributes, bool isSuperAdmin = false)
    {
        attributes = attributes.Select(a => new AttributeInput(a.Key.Trim(), a.Key.Trim() == AccessHours.Key ? AccessHours.Normalize(a.Value) : a.Value.Trim())).ToArray();
        var definitions = await db.AttributeDefinitions.AsNoTracking().Where(d => d.Code != AccessHours.Key).ToListAsync();
        if (isSuperAdmin)
            attributes = [..attributes.Where(a => a.Key == AccessHours.Key), ..definitions.SelectMany(d => Options(d).Select(v => new AttributeInput(d.Code, v)))];
        var hours = attributes.Where(a => a.Key == AccessHours.Key).Select(a => a.Value).ToArray();
        if (hours.Length is < 1 or > MaxTimeRanges || !hours.All(AccessHours.IsValid))
            throw new AppException("访问时段必须为 1～8 组同一天内的有效北京时间时段，结束时间须晚于开始时间。", AccessHours.Key);
        foreach (var group in attributes.GroupBy(a => a.Key))
        {
            if (group.Count() > MaxValues) throw new AppException("每个属性最多选择 8 个值。", group.Key);
            if (group.Select(a => a.Value).Distinct(StringComparer.Ordinal).Count() != group.Count()) throw new AppException("同一属性不能有重复值。", group.Key);
            if (group.Key == AccessHours.Key) continue;
            var definition = definitions.SingleOrDefault(d => d.Code == group.Key) ?? throw new AppException("属性定义已改变，请重新加载用户。", group.Key);
            var options = Options(definition);
            if (group.Any(a => !options.Contains(a.Value, StringComparer.Ordinal))) throw new AppException("请选择当前属性定义中的有效值。", group.Key);
        }
        return attributes;
    }
}
