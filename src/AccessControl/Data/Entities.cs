namespace AccessControl.Data;

// Department 仅保留历史枚举编号，已不参与授权；新角色使用 SubjectAttributes。
public enum DataScope { All, SubjectAttributes, Department, Self }
public enum PermissionType { Menu, Button }

public sealed class SysUser
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public string UserName { get; set; } = "";
    public string NormalizedUserName { get; set; } = "";
    public string PasswordHash { get; set; } = "";
    public string SecurityStamp { get; set; } = Guid.NewGuid().ToString("N");
    public bool IsEnabled { get; set; } = true;
    public bool IsSuperAdmin { get; set; }
    // 仅保留历史数据库列，不再用于资料编辑、展示或授权。
    public string DepartmentCode { get; set; } = "";
    public int FailedLoginCount { get; set; }
    public DateTime? LockoutEndUtc { get; set; }
    public List<SysUserRole> UserRoles { get; set; } = [];
    public List<SysUserAttribute> Attributes { get; set; } = [];

    // 系统审计字段；历史记录允许为空。保留操作者 ID 与当时名称，不建立级联外键。
    public Guid? CreatedByUserId { get; private set; }
    public string? CreatedByUserName { get; private set; }
    public DateTime? CreatedAtUtc { get; private set; }
    public Guid? UpdatedByUserId { get; private set; }
    public string? UpdatedByUserName { get; private set; }
    public DateTime? UpdatedAtUtc { get; private set; }

    internal void RecordCreated(Guid? actorId = null, string actorName = "系统")
    {
        if (CreatedAtUtc is not null) throw new InvalidOperationException("创建记录不能覆盖。");
        RecordUpdated(actorId, actorName);
        CreatedByUserId = UpdatedByUserId;
        CreatedByUserName = UpdatedByUserName;
        CreatedAtUtc = UpdatedAtUtc;
    }

    internal void RecordUpdated(Guid? actorId = null, string actorName = "系统")
    {
        UpdatedByUserId = actorId;
        UpdatedByUserName = actorName;
        UpdatedAtUtc = DateTime.UtcNow;
    }
}

public sealed class SysRole
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public string Code { get; set; } = "";
    public string Name { get; set; } = "";
    public DataScope DataScope { get; set; } = DataScope.Self;
    public string ScopeAttributeCode { get; set; } = "";

    /*
DataScope枚举类型   
| 值 | 设计含义 | 示例 |
|---|---|---|
| `All` | 全部数据 | 可以查看所有部门的用户 |
| `SubjectAttributes` | 按用户主体属性限定范围 | 根据配置的部门、场景等属性筛选 |
| `Department` | 已停用的历史值 | 请改为按主体属性并明确选择属性 |
| `Self` | 仅本人数据 | 只能查看自己的用户记录 |
    */
    public bool IsEnabled { get; set; } = true;
    public List<SysRolePermission> RolePermissions { get; set; } = [];
}

public sealed class SysPermission
{
    public Guid Id { get; set; }
    public Guid? ParentId { get; set; }
    public string Code { get; set; } = "";
    public string Name { get; set; } = "";
    public PermissionType PermissionType { get; set; }
}

public sealed class SysUserRole
{
    public Guid UserId { get; set; }
    public SysUser User { get; set; } = null!;
    public Guid RoleId { get; set; }
    public SysRole Role { get; set; } = null!;
}

public sealed class SysRolePermission
{
    public Guid RoleId { get; set; }
    public SysRole Role { get; set; } = null!;
    public Guid PermissionId { get; set; }
    public SysPermission Permission { get; set; } = null!;
}

public sealed class SysUserAttribute
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public Guid UserId { get; set; }
    public SysUser User { get; set; } = null!;
    public string AttrKey { get; set; } = "";
    public string AttrValue { get; set; } = "";
}

// 可选值使用 JSON 存储，数据库触发器校验用户值；AccessUtcHours 是不可删除的内置定义。
public sealed class SysAttributeDefinition
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public string Code { get; set; } = "";
    public string Name { get; set; } = "";
    public string OptionsJson { get; set; } = "[]";
    public string TargetKey { get; set; } = "";
}

public sealed class SysRefreshToken
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public Guid UserId { get; set; }
    public SysUser User { get; set; } = null!;
    public string TokenHash { get; set; } = "";
    public string SecurityStamp { get; set; } = "";
    public Guid FamilyId { get; set; }
    //进行关联和批量撤销，标记同一台设备如果某一个出现异常了就会批量撤销自己的JWT
    public DateTime ExpiresAtUtc { get; set; }
    public bool IsRevoked { get; set; }
    public DateTime? ConsumedAtUtc { get; set; }
}
