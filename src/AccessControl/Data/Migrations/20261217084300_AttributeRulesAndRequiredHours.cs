using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace AccessControl.Data.Migrations
{
    /// <inheritdoc />
    public partial class AttributeRulesAndRequiredHours : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.CreateTable(
                name: "SysAttributeDefinition",
                columns: table => new
                {
                    Id = table.Column<Guid>(type: "TEXT", nullable: false),
                    Code = table.Column<string>(type: "TEXT", nullable: false),
                    Name = table.Column<string>(type: "TEXT", nullable: false),
                    PermissionCode = table.Column<string>(type: "TEXT", nullable: false),
                    ScopeKey = table.Column<string>(type: "TEXT", nullable: false),
                    ScopeValue = table.Column<string>(type: "TEXT", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_SysAttributeDefinition", x => x.Id);
                });

            migrationBuilder.CreateIndex(
                name: "IX_SysAttributeDefinition_Code",
                table: "SysAttributeDefinition",
                column: "Code",
                unique: true);

            // 仅迁移原来缺失的时间配置，不覆盖已有属性或角色关系。
            migrationBuilder.Sql("""
                INSERT INTO SysPermission (Id, ParentId, Code, Name, PermissionType)
                VALUES ('00000000-0000-0000-0000-000000000008', NULL, 'attribute:manage', '属性与规则管理', 0);
                UPDATE SysRefreshToken SET IsRevoked = 1 WHERE UserId IN (
                    SELECT Id FROM SysUser u WHERE NOT EXISTS (
                        SELECT 1 FROM SysUserAttribute a WHERE a.UserId = u.Id AND a.AttrKey = 'AccessUtcHours'));
                UPDATE SysUser SET SecurityStamp = lower(hex(randomblob(16))) WHERE NOT EXISTS (
                    SELECT 1 FROM SysUserAttribute a WHERE a.UserId = SysUser.Id AND a.AttrKey = 'AccessUtcHours');
                INSERT INTO SysUserAttribute (Id, UserId, AttrKey, AttrValue)
                SELECT hex(randomblob(4)) || '-' || hex(randomblob(2)) || '-' || hex(randomblob(2)) || '-' || hex(randomblob(2)) || '-' || hex(randomblob(6)),
                       u.Id, 'AccessUtcHours', '00:00-24:00'
                FROM SysUser u WHERE NOT EXISTS (
                    SELECT 1 FROM SysUserAttribute a WHERE a.UserId = u.Id AND a.AttrKey = 'AccessUtcHours');
                """);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.Sql("DELETE FROM SysPermission WHERE Code = 'attribute:manage';");
            migrationBuilder.DropTable(
                name: "SysAttributeDefinition");
        }
    }
}
