using AccessControl.Security;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using StackExchange.Redis;
using static TestLog;

internal static class RedisTests
{
    public static async Task RunAsync(TestApp app)
    {
        using var admin=await app.Login();
        var cache=app.Services.GetRequiredService<RedisSecurityStampCache>();
        var redis=app.Services.GetRequiredService<IConnectionMultiplexer>();
        Check(!cache.IsDegraded && await redis.GetDatabase().PingAsync()<TimeSpan.FromSeconds(5),"真实Redis可用，未静默降级");
        var snapshot=await app.Snapshots.GetAsync(admin.Current.Principal);
        var reads=app.Sql.Reads;
        await app.Snapshots.GetAsync(admin.Current.Principal);
        Check(app.Sql.Reads==reads,"热缓存核验安全戳与完整快照零SQL查询");
        var fresh=new UserAuthSnapshotService(app.Factory,cache);
        Check((await fresh.GetAsync(admin.Current.Principal))?.Stamp==snapshot!.Stamp && app.Sql.Reads==reads,"新快照服务从Redis反序列化Frozen集合，无内存缓存");
        var key=cache.SnapshotKey($"auth:{admin.Id}:{snapshot!.Stamp}");
        Check(await redis.GetDatabase().KeyExistsAsync(key),"完整快照存在版本化Redis键");
        var ttl=await redis.GetDatabase().KeyTimeToLiveAsync(key);
        Check(ttl>TimeSpan.Zero && ttl<=TimeSpan.FromMinutes(5),"快照设置有限TTL");
        var id=Guid.NewGuid();
        var entered=new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var release=new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var read=cache.GetAsync(id,async()=>{entered.SetResult();await release.Task;return "old";});
        await entered.Task;
        var remove=cache.RemoveAsync(id);
        release.SetResult();await Task.WhenAll(read,remove);
        Check(await cache.GetAsync(id,()=>Task.FromResult("new"))=="new","并发读穿不会在删除后写回旧安全戳");
        var restarted=new RedisSecurityStampCache(redis,NullLogger<RedisSecurityStampCache>.Instance);
        Check(await restarted.GetAsync(id,()=>Task.FromResult("restart"))=="restart","进程新命名空间不复用崩溃前缓存");
        var options=ConfigurationOptions.Parse("127.0.0.1:1,abortConnect=false,connectTimeout=100,asyncTimeout=100,connectRetry=0");
        options.BacklogPolicy=BacklogPolicy.FailFast;
        using var offlineRedis=await ConnectionMultiplexer.ConnectAsync(options);
        var offline=new RedisSecurityStampCache(offlineRedis,NullLogger<RedisSecurityStampCache>.Instance);
        var count=0;
        Task<string> Database()=>Task.FromResult((++count).ToString());
        await offline.GetAsync(id,Database);await offline.RemoveAsync(id);
        Check(await offline.GetAsync(id,Database)=="2" && offline.IsDegraded,"Redis故障后持续回源数据库");
        var snapshots=0;
        Task<UserAuthSnapshot?> Load(){snapshots++;return Task.FromResult<UserAuthSnapshot?>(snapshot);}
        await offline.GetSnapshotAsync("test",Load);await offline.GetSnapshotAsync("test",Load);
        Check(snapshots==2,"降级后完整快照每次回源");
        // Deliberately corrupt only this test process's key.
        await redis.GetDatabase().StringSetAsync(key,"{bad-json");
        Check((await app.Snapshots.GetAsync(admin.Current.Principal))?.Id==admin.Id,"损坏缓存回源恢复而不是让用户页面报错");
    }
}

