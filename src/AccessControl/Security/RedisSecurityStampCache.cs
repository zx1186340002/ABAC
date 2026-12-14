using StackExchange.Redis;
using System.Text.Json;
using System.Collections.Frozen;
using AccessControl.Data;

namespace AccessControl.Security;
//企业项目里，Redis 用作缓存时，通常也是直接按 Key–Value 存储，不需要像 EF Core 那样配置表映射。
// 单实例 SQLite 应用：Redis 保存当前安全戳和完整快照，"!" 表示停用或用户不存在。
public sealed class RedisSecurityStampCache(IConnectionMultiplexer redis, ILogger<RedisSecurityStampCache> logger)
{
    private readonly SemaphoreSlim gate = new(1, 1);
    // 每次启动使用新命名空间，避免上次崩溃（SQL 已提交、Redis 尚未失效）留下旧安全戳。
    private readonly string prefix = $"access-control:{Guid.NewGuid():N}:";
    private bool bypassRedis;
    internal bool IsDegraded => bypassRedis;
    internal string Key(Guid id) => prefix + $"stamp:{id}";
    internal string SnapshotKey(string key) => prefix + key;

    public async Task<string> GetAsync(Guid id, Func<Task<string>> readDatabase)
    {
        await gate.WaitAsync();
        try
        {
            if (!bypassRedis)
            {
                try
                {
                    var value = await redis.GetDatabase().StringGetAsync(Key(id));
                    if (value.HasValue) return value.ToString();
                    var stamp = await readDatabase();
                    await redis.GetDatabase().StringSetAsync(Key(id), stamp, TimeSpan.FromMinutes(5));
                    return stamp;
                }
                catch (RedisException ex) { Degrade(ex); }
            }
            return await readDatabase();
        }
        finally { gate.Release(); }
    }

    public async Task<UserAuthSnapshot?> GetSnapshotAsync(string key, Func<Task<UserAuthSnapshot?>> readDatabase)
    {
        await gate.WaitAsync();
        try
        {
            if (!bypassRedis)
            {
                try
                {
                    var value = await redis.GetDatabase().StringGetAsync(SnapshotKey(key));
                    if (value.HasValue) return JsonSerializer.Deserialize<StoredSnapshot>(value.ToString())?.ToSnapshot();
                    var snapshot = await readDatabase();
                    if (snapshot is not null)
                        await redis.GetDatabase().StringSetAsync(SnapshotKey(key), JsonSerializer.Serialize(snapshot), TimeSpan.FromMinutes(5));
                    return snapshot;
                }
                catch (RedisException ex) { Degrade(ex); }
            }
            return await readDatabase();
        }
        finally { gate.Release(); }
    }

    public async Task RemoveAsync(Guid id, string? oldStamp = null)
    {
        // 与读穿缓存共用锁，防止“删除后又被并发查询写回旧值”。
        await gate.WaitAsync();
        try
        {
            if (!bypassRedis)
            {
                try
                {
                    RedisKey[] keys = oldStamp is null ? [Key(id)] : [Key(id), SnapshotKey($"auth:{id}:{oldStamp}")];
                    await redis.GetDatabase().KeyDeleteAsync(keys);
                }
                catch (RedisException ex) { Degrade(ex); }
            }
        }
        finally { gate.Release(); }
    }

    private void Degrade(RedisException exception)
    {
        // 故障后本进程持续回源，不能自动重新相信可能错过失效通知的缓存。
        // Redis 恢复后重启应用即可恢复缓存，新命名空间会从 SQLite 重新加载。
        bypassRedis = true;
        logger.LogWarning(exception, "Redis 安全戳缓存不可用，本进程改用 SQLite 核验；Redis 恢复后重启应用可重新启用缓存。");
    }

    // JSON 使用普通数组/字典还原，业务层仍使用原来的 Frozen 只读集合。
    private sealed record StoredRole(string Code, DataScope Scope, string[] Permissions);
    private sealed record StoredSnapshot(Guid Id, string UserName, string Stamp, bool IsSuperAdmin,
        string DepartmentCode, StoredRole[] Roles, Dictionary<string, string[]> Attributes)
    {
        public UserAuthSnapshot ToSnapshot() => new(Id, UserName, Stamp, IsSuperAdmin, DepartmentCode,
            Roles.Select(r => new RoleSnapshot(r.Code, r.Scope, r.Permissions.ToFrozenSet(StringComparer.Ordinal))).ToArray(),
            Attributes.ToFrozenDictionary(a => a.Key, a => a.Value.ToFrozenSet(StringComparer.Ordinal), StringComparer.Ordinal));
    }
}
