# ASP.NET Core + Blazor 用户权限管理

.NET 10、Blazor Interactive Server、EF Core SQLite、JWT + SecurityStamp、RBAC + ABAC。页面通过 DI 调用应用服务，无需通过 HTTP API 绕行。Redis 同时保存当前安全戳和按安全戳分版本的完整权限快照，不再使用 `IMemoryCache` 保存权限快照。

## 启动

需要 .NET 10 SDK 和运行中的 Docker Desktop（Linux containers）。在仓库根目录执行：

```powershell
./scripts/Start-Redis.ps1
dotnet restore
dotnet run --project src/AccessControl
```

访问 <http://localhost:5188>。程序自动迁移 SQLite 并在空库创建管理员 `admin`。开发环境首次生成的随机密码保存在 `src/AccessControl/App_Data/bootstrap-admin.txt`；登录后可在首页修改密码，再删除该文件。已有数据库不会重新生成或覆盖管理员密码。

`launchSettings.json` 指定 `ASPNETCORE_ENVIRONMENT=Development`，表示开发环境；该文件必须是合法 JSON，不能加行尾注释。

本次配置的独立 Redis 容器为 `abac-auth-redis`，镜像 `redis:8.6`，本机已验证版本 **8.6.8**，端口 **127.0.0.1:6380**。容器随 Docker 启动恢复运行；缓存无持久化，重启后从 SQLite 重建。只绑定回环地址，不对局域网开放。

如 Docker 已在 PATH，也可直接运行：

```powershell
docker compose up -d --wait
docker compose ps
docker exec abac-auth-redis redis-cli ping
docker compose stop redis
```

## Redis 最小改动在哪里

- `Security/RedisSecurityStampCache.cs`：保存 `stamp:{id} → SecurityStamp` 和 `auth:{id}:{stamp} → 完整快照 JSON`；安全戳值 `!` 表示用户不存在或已停用，两类缓存 TTL 均为 5 分钟，实际 key 共用进程启动时生成的命名空间前缀。
- `Security/Infrastructure.cs`：`UserAuthSnapshotService.GetAsync` 先查 Redis 当前安全戳。戳不一致则拒绝；一致再取 Redis 中对应版本的完整快照。未命中才查询 SQLite 并再次检查启用状态和安全戳。
- `Extensions/ApplicationServiceExtensions.cs`：注册一个共享的 `IConnectionMultiplexer` 和缓存服务。
- `AuthService`、`UserManagementService`、`RoleManagementService`：SQL 事务提交后，统一 `await snapshots.RemoveAsync(...)`，一次删除 Redis 当前安全戳和旧版本快照，再通知已连接的 Blazor 会话退出。
- `appsettings.json`：`ConnectionStrings:Redis` 默认为 `127.0.0.1:6380`。

正常请求路径：

```text
JWT 验签、有效期校验
  → Redis 当前安全戳与 JWT.sst 比较
  → Redis auth:{id}:{stamp} 权限/属性快照
  → RBAC 功能权限 + ABAC 数据/环境条件
```

缓存同时命中时，`GetAsync` **不查询 SQLite**。密码、启用状态、角色分配、角色定义、主体属性变化、退出登录和刷新令牌重放都会撤销旧会话。过期令牌不能仅凭安全戳继续使用。

为保持代码少、保证当前单实例应用的正确性：读穿缓存与失效操作共用一个异步锁，防止删除后写回旧值；每次应用启动使用新的 Redis 键前缀，避免进程崩溃时留下的旧安全戳被再次信任。旧前缀会在 5 分钟内自然过期，无需清空 Redis。

Redis 读写发生故障后，**当前进程持续回退到 SQLite 核验**，不会因为 Redis 重连而重新信任可能漏掉失效通知的缓存。Redis 恢复后，重启应用即可重新启用缓存。启动 Redis 后应再启动应用；日志会记录是否发生降级。

这是针对当前 **单应用实例 + SQLite** 的方案，不提供多实例失效广播。直接在数据库工具中修改账号/权限不会调用失效服务，旧安全戳可能持续到 5 分钟缓存过期；敏感变更应走应用服务。未来多实例需要共享版本/可靠失效事件，而不是简单复制当前进程内通知。

## 功能与权限

- 用户：创建、分页搜索、部门、启停、删除、重置密码、角色及主体属性分配。
- 角色：创建、修改、启停、删除、权限树勾选、数据范围。
- 数据范围：全部、主体属性、本部门、仅本人。不同角色仅合并**当前权限码**对应的数据范围，避免“全局只读”扩大“本部门修改”权限。
- 用户模块的主体属性范围使用 `DepartmentCode=IT` 等多值标签；`SceneCode`、`ZoneCode` 可保存，未来业务资源处理器按需使用。
- 可选环境属性 `AccessUtcHours=8-18` 使用服务器 UTC 时间，结束小时不包含在内；`0-24` 为全天。配置错误拒绝访问。
- 超管以外不能自行分配角色/属性、创建/删除账号、管理角色或修改超管；有角色账号的密码只能由超管重置，防止接管高权限账号。
- 查询在 SQL `Where` 中应用统一的 `UserDataScope.Filter` 后再统计和分页；写操作复用同一条件表达式。这里没有把用户专属过滤状态放入共享 `DbContext`。

数据库包括 7 张业务表，以及 EF Core 的迁移管理表。数据库默认为 `src/AccessControl/App_Data/auth.db`；时间使用 UTC `DateTime`，适配 SQLite 比较。密码使用 ASP.NET Core `PasswordHasher`；仅高熵刷新令牌使用 SHA-256 存储。刷新令牌单次使用、轮换、固定 7 天会话上限，重放撤销该用户所有会话。

浏览器会话存储采用 `ProtectedLocalStorage`；关闭预渲染，在首个交互渲染后恢复身份。浏览器 Web Locks 串行化跨标签页刷新，要求 localhost 或 HTTPS。每分钟尝试续期，3 分钟定时复核安全戳，入站活动 30 秒节流检查；服务端授权始终独立执行，页面按钮隐藏不是安全边界。退出按钮会撤销该用户的所有会话。

## 验证与迁移

```powershell
dotnet build --no-restore
dotnet run --project tests/AccessControl.Tests --no-build
```

集成测试使用真实 Redis、独立临时 SQLite 文件及 ASP.NET Core TestServer，覆盖零 SQL 缓存命中、授权越界、会话撤销、刷新重放、并发失效和 Redis 故障回退。测试不会改动应用的用户数据库。

后续模型变化：

```powershell
dotnet tool restore
dotnet build src/AccessControl --no-restore
dotnet ef migrations add YourChange --project src/AccessControl --output-dir Data/Migrations --no-build
```

下次启动会自动应用迁移。`Directory.Build.props` 关闭 SourceLink 查询，因为当前仓库使用 SHA-256 Git 提交 ID，与 SDK 自带校验不兼容。

## 部署配置

通过环境变量配置 `ConnectionStrings__AuthDatabase`、`ConnectionStrings__Redis`、`Jwt__SigningKey` 和首次建库使用的 `Bootstrap__Password`。生产环境要求显式设置至少 32 字节的随机 JWT 密钥，不会自动生成开发配置。保持 `App_Data/keys` 和 SQLite 持久化、限制文件访问，并使用 HTTPS；远程 Redis 应另配认证及 TLS。

参考：[Redis 官方 Windows Docker 安装](https://redis.io/docs/latest/install/install-redis/install-redis-on-windows/)、[官方 .NET 客户端说明](https://redis.io/docs/latest/develop/clients/dotnet/)、[Blazor 服务端认证](https://learn.microsoft.com/en-us/aspnet/core/blazor/security/server/?view=aspnetcore-10.0)。
