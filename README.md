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
- 用户模块的主体属性范围继续使用 `DepartmentCode=IT` 等多值标签。自定义规则可匹配目标用户的所属部门，或已存储的主体属性（例如 `SceneCode=SCENE_A`）。资源属性来自后端加载的数据。
- 必填内置属性 `AccessUtcHours` 在界面中使用时间段列表，每行填写开始和结束时间（服务器 UTC，同一天内结束必须晚于开始）；兼容原有 `8-17`。`00:00-24:00` 为全天，结束时刻不包含在内，多组满足任意一组即可。缺失或任何时段格式错误都会拒绝，包括超级管理员；旧的反向时段需由管理员修正。填写错误显示在对应输入框下方，保存失败保留输入。
- 超管以外不能分配角色、创建/删除账号、管理角色或修改超管；有角色账号的密码只能由超管重置。新增 `attribute:manage` 权限允许管理员管理属性与规则，包括逐个修改普通用户属性；修改超管属性仍要求超管身份。
- 查询在 SQL `Where` 中应用统一的 `UserDataScope.Filter` 后再统计和分页；写操作复用同一条件表达式。这里没有把用户专属过滤状态放入共享 `DbContext`。

数据库包括 8 张业务表，以及 EF Core 的迁移管理表。数据库默认为 `src/AccessControl/App_Data/auth.db`；时间使用 UTC `DateTime`，适配 SQLite 比较。密码使用 ASP.NET Core `PasswordHasher`；仅高熵刷新令牌使用 SHA-256 存储。刷新令牌单次使用、轮换、固定 7 天会话上限，重放撤销该用户所有会话。

浏览器会话存储采用 `ProtectedLocalStorage`；关闭预渲染，在首个交互渲染后恢复身份。浏览器 Web Locks 串行化跨标签页刷新，要求 localhost 或 HTTPS。每分钟尝试续期，3 分钟定时复核安全戳，入站活动 30 秒节流检查；服务端授权始终独立执行，页面按钮隐藏不是安全边界。退出按钮会撤销该用户的所有会话。

相同令牌同步不会重复通知授权组件。其他标签页切换账号时，当前电路保持未登录，需主动登录后才绑定新账号。未登录或会话失效时显示登录提示，保留当前地址；点击登录并成功后返回原地址。

## 属性与规则

- 访问 `/users`，在用户管理中切换“用户列表”与“属性与规则”。旧 `/attributes` 地址兼容进入同一页面的属性分区。创建属性时必须同时选择操作权限和适用范围。第一阶段每个属性对应一条规则，属性为布尔资格；适用时必须为 `true`，多条规则采用 AND。不支持任意 C#/SQL 脚本。
- 适用范围可选择全部目标、目标所属部门，或目标已有属性键值匹配。未匹配范围的规则不参与本次判断；自定义规则不会扩大原有角色数据范围。
- 创建定义、规则和所有用户的默认 `false` 在同一个事务中完成；后续新用户也会自动获得全部属性，默认 `false`。规则调整保留所有用户已有的属性值。内置部门/时间规则不能被重新定义。
- 用户属性统一在“用户列表 → 编辑用户 → 用户属性”维护；“属性与规则”只定义属性与规则。操作和范围旁有解释、操作者/目标用户示例及实时中文规则预览，操作使用中文选项。
- 属性管理员可以在用户列表切换“仅维护属性”，即使普通业务查看被新规则限制也能分配资格；该模式复用原属性管理权限，仅提供用户摘要及属性维护，不授予基本信息或角色修改权限。属性列表也支持搜索和 SQL 分页。保存属性不改变角色或所属部门；角色保存与属性保存分开。
- 配置/修改规则会清理 Redis 快照，保留现有登录；下一次业务操作直接读取新规则，默认缺失资格也拒绝。修改某个用户的属性仍会撤销该用户的会话。`attribute:manage` 管理入口不接受自定义规则绑定，管理员可以在业务权限默认拒绝时继续分配资格，但仍必须满足 UTC 时间规则。
- 访问时段支持 1～8 组，允许部门最多 20 个。已有空行、重复值或无效时段时禁用对应新增按钮；后端同步检查数量、空值及重复值。时段保存为 `HH:mm-HH:mm`，`8-17` 与 `08:00-17:00` 视为重复。允许部门为空时仍按角色的数据范围执行，不会绕过默认部门规则。
- 规则按需读取 SQLite，不增加规则缓存和失效协议；用户快照仍走 Redis。用户列表在 SQL 中完成自定义规则和部门过滤后再统计/分页，单条操作复用相同表达式，并检查修改前后的目标。
- 迁移会保留已有时间配置，仅给缺失的用户补充全天 UTC 并撤销其旧会话；不会修改角色关系和其他属性。新建用户界面默认全天，可以在创建时收紧，之后可增加多个时段。时间规则限制服务端业务操作，登录本身不代表获得业务操作许可。

## 验证与迁移

可操作的示例账号、规则和预期结果见 [DEMO.md](DEMO.md)。运行 `./Start-Demo.ps1` 会在开发环境启动独立的 `auth-demo.db`，地址为 `http://localhost:5190`；不会修改日常使用的 `auth.db`。演示页内附测试案例，重复启动不重置数据。普通启动及生产环境不导入演示账号。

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
