namespace AccessControl.Data;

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
    public string DepartmentCode { get; set; } = "";
    public int FailedLoginCount { get; set; }
    public DateTime? LockoutEndUtc { get; set; }
    public List<SysUserRole> UserRoles { get; set; } = [];
    public List<SysUserAttribute> Attributes { get; set; } = [];
}

public sealed class SysRole
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public string Code { get; set; } = "";
    public string Name { get; set; } = "";
    public DataScope DataScope { get; set; } = DataScope.Self;

    /*
DataScope枚举类型   
| 值 | 设计含义 | 示例 |
|---|---|---|
| `All` | 全部数据 | 可以查看所有部门的用户 |
| `SubjectAttributes` | 按用户主体属性限定范围 | 根据配置的部门、场景等属性筛选 |
| `Department` | 本部门数据 | 只能查看与自己同部门的用户 |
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
