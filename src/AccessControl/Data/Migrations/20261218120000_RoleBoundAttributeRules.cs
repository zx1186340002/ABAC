using Microsoft.EntityFrameworkCore.Migrations;

namespace AccessControl.Data.Migrations;

public partial class RoleBoundAttributeRules : Migration
{
    protected override void Up(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.DropColumn(name: "PermissionCode", table: "SysAttributeDefinition");
        migrationBuilder.DropColumn(name: "ScopeKey", table: "SysAttributeDefinition");
        migrationBuilder.DropColumn(name: "ScopeValue", table: "SysAttributeDefinition");
        // 授权语义改变，升级后旧会话必须重新登录。
        migrationBuilder.Sql("UPDATE SysUser SET SecurityStamp = lower(hex(randomblob(16))); UPDATE SysRefreshToken SET IsRevoked = 1;");
    }

    protected override void Down(MigrationBuilder migrationBuilder)
        => throw new NotSupportedException("已移除的独立操作规则无法自动还原，请恢复升级前数据库备份。");
}
