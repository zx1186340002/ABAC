using Microsoft.EntityFrameworkCore.Migrations;

namespace AccessControl.Data.Migrations;

public partial class AttributeValueLists : Migration
{
    protected override void Up(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.AddColumn<string>(name: "OptionsJson", table: "SysAttributeDefinition", type: "TEXT", nullable: false, defaultValue: "[]");
        migrationBuilder.AddColumn<string>(name: "TargetKey", table: "SysAttributeDefinition", type: "TEXT", nullable: false, defaultValue: "");
        migrationBuilder.AddColumn<string>(name: "ScopeAttributeCode", table: "SysRole", type: "TEXT", nullable: false, defaultValue: "");
        migrationBuilder.Sql("""
            UPDATE SysAttributeDefinition SET OptionsJson = '["允许"]';
            DELETE FROM SysUserAttribute WHERE AttrKey IN (SELECT Code FROM SysAttributeDefinition) AND AttrValue = 'false';
            UPDATE SysUserAttribute SET AttrValue = '允许' WHERE AttrKey IN (SELECT Code FROM SysAttributeDefinition) AND AttrValue = 'true';
            UPDATE SysAttributeDefinition SET ScopeValue = '允许' WHERE ScopeKey IN (SELECT Code FROM SysAttributeDefinition) AND ScopeValue = 'true';
            UPDATE SysAttributeDefinition SET ScopeKey = '', ScopeValue = '' WHERE ScopeKey IN (SELECT Code FROM SysAttributeDefinition) AND ScopeValue = 'false';
            UPDATE SysRole SET ScopeAttributeCode = 'DepartmentCode' WHERE DataScope = 1;
            """);
    }
    protected override void Down(MigrationBuilder migrationBuilder)
    {
        // 列表属性无法无损还原为布尔属性，避免回滚静默破坏授权数据。
        throw new NotSupportedException("列表属性不能自动还原为布尔属性，请恢复升级前的数据库备份。");
    }
}
