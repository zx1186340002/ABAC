using Microsoft.EntityFrameworkCore.Migrations;

namespace AccessControl.Data.Migrations;

public partial class AttributeDatabaseConstraints : Migration
{
    protected override void Up(MigrationBuilder migrationBuilder)
    {
        // SQLite 逐张重建：先定义表，再用户属性表。全程保留外键检查，并在同一事务内完成。
        // 不自动创建未知属性或扩大可选值；历史非法数据会让迁移回滚，需先人工修正。
        migrationBuilder.Sql("""
            CREATE TABLE "new_SysAttributeDefinition" (
                "Id" TEXT NOT NULL CONSTRAINT "PK_SysAttributeDefinition" PRIMARY KEY,
                "Code" TEXT NOT NULL, "Name" TEXT NOT NULL, "OptionsJson" TEXT NOT NULL, "TargetKey" TEXT NOT NULL,
                CONSTRAINT "AK_SysAttributeDefinition_Code" UNIQUE ("Code"));
            INSERT INTO "new_SysAttributeDefinition" SELECT "Id", "Code", "Name", "OptionsJson", "TargetKey" FROM "SysAttributeDefinition";
            DROP TABLE "SysAttributeDefinition";
            ALTER TABLE "new_SysAttributeDefinition" RENAME TO "SysAttributeDefinition";
            CREATE UNIQUE INDEX "IX_SysAttributeDefinition_Code" ON "SysAttributeDefinition" ("Code");
            INSERT INTO "SysAttributeDefinition" ("Id", "Code", "Name", "OptionsJson", "TargetKey")
                VALUES ('00000000-0000-0000-0000-000000000100', 'AccessUtcHours', '访问时间', '[]', '');

            CREATE TABLE "new_SysUserAttribute" (
                "Id" TEXT NOT NULL CONSTRAINT "PK_SysUserAttribute" PRIMARY KEY,
                "UserId" TEXT NOT NULL, "AttrKey" TEXT NOT NULL, "AttrValue" TEXT NOT NULL,
                CONSTRAINT "FK_SysUserAttribute_SysUser_UserId" FOREIGN KEY ("UserId") REFERENCES "SysUser" ("Id") ON DELETE CASCADE,
                CONSTRAINT "FK_SysUserAttribute_SysAttributeDefinition_AttrKey" FOREIGN KEY ("AttrKey") REFERENCES "SysAttributeDefinition" ("Code") ON DELETE RESTRICT);
            INSERT INTO "new_SysUserAttribute" SELECT "Id", "UserId", "AttrKey", "AttrValue" FROM "SysUserAttribute";
            DROP TABLE "SysUserAttribute";
            ALTER TABLE "new_SysUserAttribute" RENAME TO "SysUserAttribute";
            CREATE INDEX "IX_SysUserAttribute_AttrKey" ON "SysUserAttribute" ("AttrKey");
            CREATE UNIQUE INDEX "IX_SysUserAttribute_UserId_AttrKey_AttrValue" ON "SysUserAttribute" ("UserId", "AttrKey", "AttrValue");
            """);

        foreach (var operation in new[] { "INSERT", "UPDATE" })
        {
            migrationBuilder.Sql($"""
                CREATE TRIGGER "TR_AttributeDefinition_{operation}" BEFORE {operation} ON "SysAttributeDefinition"
                BEGIN
                    SELECT CASE WHEN json_valid(NEW.OptionsJson) = 0
                        THEN RAISE(ABORT, 'Attribute options must be valid JSON') END;
                    SELECT CASE WHEN json_type(NEW.OptionsJson) <> 'array'
                        OR (NEW.Code <> 'AccessUtcHours' AND json_array_length(NEW.OptionsJson) NOT BETWEEN 1 AND 8)
                        OR (NEW.Code = 'AccessUtcHours' AND (NEW.OptionsJson <> '[]' OR NEW.TargetKey <> '' OR NEW.Name <> '访问时间'))
                        THEN RAISE(ABORT, 'Invalid attribute option list or system definition') END;
                    SELECT CASE WHEN EXISTS (SELECT 1 FROM json_each(NEW.OptionsJson)
                        WHERE type <> 'text' OR length(value) NOT BETWEEN 1 AND 128 OR value <> trim(value))
                        OR (SELECT count(*) FROM json_each(NEW.OptionsJson)) <>
                           (SELECT count(DISTINCT value COLLATE BINARY) FROM json_each(NEW.OptionsJson))
                        THEN RAISE(ABORT, 'Attribute options must be distinct nonempty strings') END;
                    SELECT CASE WHEN EXISTS (SELECT 1 FROM SysAttributeDefinition WHERE Id = NEW.Id AND Code <> NEW.Code)
                        THEN RAISE(ABORT, 'Attribute code cannot be changed') END;
                    SELECT CASE WHEN NEW.Code <> 'AccessUtcHours' AND EXISTS (
                        SELECT 1 FROM SysUserAttribute a WHERE a.AttrKey = NEW.Code
                        AND NOT EXISTS (SELECT 1 FROM json_each(NEW.OptionsJson) v WHERE v.value COLLATE BINARY = a.AttrValue))
                        THEN RAISE(ABORT, 'Remove assigned attribute values before removing options') END;
                END;
                """);

            var start = Minute("substr(NEW.AttrValue, 1, instr(NEW.AttrValue, '-') - 1)");
            var end = Minute("substr(NEW.AttrValue, instr(NEW.AttrValue, '-') + 1)");
            migrationBuilder.Sql($"""
                CREATE TRIGGER "TR_UserAttribute_{operation}" BEFORE {operation} ON "SysUserAttribute"
                BEGIN
                    SELECT CASE WHEN NOT EXISTS (SELECT 1 FROM SysAttributeDefinition WHERE Code = NEW.AttrKey)
                        THEN RAISE(ABORT, 'Attribute definition does not exist') END;
                    SELECT CASE WHEN NEW.AttrKey <> 'AccessUtcHours' AND NOT EXISTS (
                        SELECT 1 FROM SysAttributeDefinition d, json_each(d.OptionsJson) v
                        WHERE d.Code = NEW.AttrKey AND v.type = 'text' AND v.value COLLATE BINARY = NEW.AttrValue)
                        THEN RAISE(ABORT, 'Attribute value is not a defined option') END;
                    SELECT CASE WHEN NEW.AttrKey = 'AccessUtcHours' AND NOT ({start} >= 0 AND {start} < {end} AND {end} <= 1440)
                        THEN RAISE(ABORT, 'Invalid same-day access time range') END;
                    SELECT CASE WHEN (SELECT count(*) FROM SysUserAttribute
                        WHERE UserId = NEW.UserId AND AttrKey = NEW.AttrKey AND Id <> NEW.Id) >= 8
                        THEN RAISE(ABORT, 'At most eight values per user attribute') END;
                END;
                """);
        }
        migrationBuilder.Sql("""
            CREATE TRIGGER "TR_AttributeDefinition_Delete" BEFORE DELETE ON "SysAttributeDefinition"
            BEGIN
                SELECT CASE WHEN OLD.Code = 'AccessUtcHours' OR EXISTS (SELECT 1 FROM SysUserAttribute WHERE AttrKey = OLD.Code)
                    THEN RAISE(ABORT, 'System or assigned attribute definition cannot be deleted') END;
            END;
            CREATE TRIGGER "TR_AttributeDefinition_Code" BEFORE UPDATE OF Code ON "SysAttributeDefinition"
            WHEN OLD.Code <> NEW.Code
            BEGIN
                SELECT RAISE(ABORT, 'Attribute code cannot be changed');
            END;
            -- 触发数据库校验，拒绝带有非法历史数据的升级，不静默删除或授予权限。
            UPDATE SysAttributeDefinition SET OptionsJson = OptionsJson;
            UPDATE SysUserAttribute SET AttrValue = AttrValue;
            """);
    }

    // 兼容历史的 8-17 和标准 08:00-17:00；非法格式返回 -1。
    private static string Minute(string part) => $"""
        (CASE WHEN {part} GLOB '[0-9]' OR {part} GLOB '[0-9][0-9]' THEN CAST({part} AS INTEGER) * 60
         WHEN length({part}) = 5 AND {part} GLOB '[0-9][0-9]:[0-5][0-9]'
         THEN CAST(substr({part}, 1, 2) AS INTEGER) * 60 + CAST(substr({part}, 4, 2) AS INTEGER)
         ELSE -1 END)
        """;

    protected override void Down(MigrationBuilder migrationBuilder)
    {
        foreach (var name in new[] { "TR_AttributeDefinition_INSERT", "TR_AttributeDefinition_UPDATE", "TR_UserAttribute_INSERT",
            "TR_UserAttribute_UPDATE", "TR_AttributeDefinition_Delete", "TR_AttributeDefinition_Code" })
            migrationBuilder.Sql($"""DROP TRIGGER IF EXISTS "{name}";""");
        migrationBuilder.Sql("""
            CREATE TABLE "old_SysUserAttribute" (
                "Id" TEXT NOT NULL CONSTRAINT "PK_SysUserAttribute" PRIMARY KEY,
                "UserId" TEXT NOT NULL, "AttrKey" TEXT NOT NULL, "AttrValue" TEXT NOT NULL,
                CONSTRAINT "FK_SysUserAttribute_SysUser_UserId" FOREIGN KEY ("UserId") REFERENCES "SysUser" ("Id") ON DELETE CASCADE);
            INSERT INTO "old_SysUserAttribute" SELECT "Id", "UserId", "AttrKey", "AttrValue" FROM "SysUserAttribute";
            DROP TABLE "SysUserAttribute";
            ALTER TABLE "old_SysUserAttribute" RENAME TO "SysUserAttribute";
            CREATE UNIQUE INDEX "IX_SysUserAttribute_UserId_AttrKey_AttrValue" ON "SysUserAttribute" ("UserId", "AttrKey", "AttrValue");
            DELETE FROM SysAttributeDefinition WHERE Code = 'AccessUtcHours';
            CREATE TABLE "old_SysAttributeDefinition" (
                "Id" TEXT NOT NULL CONSTRAINT "PK_SysAttributeDefinition" PRIMARY KEY,
                "Code" TEXT NOT NULL, "Name" TEXT NOT NULL, "OptionsJson" TEXT NOT NULL, "TargetKey" TEXT NOT NULL);
            INSERT INTO "old_SysAttributeDefinition" SELECT "Id", "Code", "Name", "OptionsJson", "TargetKey" FROM "SysAttributeDefinition";
            DROP TABLE "SysAttributeDefinition";
            ALTER TABLE "old_SysAttributeDefinition" RENAME TO "SysAttributeDefinition";
            CREATE UNIQUE INDEX "IX_SysAttributeDefinition_Code" ON "SysAttributeDefinition" ("Code");
            """);
    }
}
