using AccessControl.Data;
using AccessControl.Security;
using AccessControl.Services;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using static TestLog;

internal static class AttributeRuleTests
{
    public static async Task RunAsync(TestApp app)
    {
        DateTime Utc(int hour, int minute = 0) => new(2026, 12, 18, hour, minute, 0, DateTimeKind.Utc);
        Check(AccessHours.Allows(["08:00-17:00"], Utc(0)), "北京时间08:00含开始边界");
        Check(!AccessHours.Allows(["08:00-17:00"], Utc(9)), "北京时间17:00不含结束边界");
        Check(!AccessHours.Allows(["08:00-17:00"], Utc(23,59)), "北京时间07:59拒绝");
        Check(AccessHours.Allows(["00:00-01:00"], Utc(16,30)), "UTC跨日正确换算为北京时间00:30");
        Check(AccessHours.Allows(["08:00-12:00","13:00-17:00"], Utc(5)) &&
            !AccessHours.Allows(["08:00-12:00","13:00-17:00"], Utc(4,30)), "多时段允许并集但拒绝午休空档");
        foreach (var bad in new[] { "22:00-06:00", "08:00-08:00", "24:00-24:00", "25:00-26:00", "bad" })
            Check(!AccessHours.IsValid(bad), "拒绝无效时段 " + bad);
        Check(AccessHours.Normalize("8-17") == "08:00-17:00", "旧小时格式兼容");
        Check(!AccessHours.Allows([], Utc(3)) && !AccessHours.Allows(["0-24","bad"], Utc(3)), "缺失或混入错误时间默认拒绝");
        Check(AccessHours.Allows([AccessHours.AllDay], Utc(15,59)), "全天允许北京时间23:59");

        using var admin = await app.Login();
        foreach (var n in new[] {"rule_operator","rule_east","rule_west","attribute_admin"})
            await admin.Users.CreateAsync(n, TestApp.UserPassword);
        var opId = await app.Id("rule_operator");
        var eastId = await app.Id("rule_east");
        var westId = await app.Id("rule_west");
        var attrAdminId = await app.Id("attribute_admin");
        await admin.Attributes.SaveDefinitionAsync(null, "测试区域", ["华东","华西"], AttributeManagementService.SelfTarget);
        var definition = (await admin.Attributes.DefinitionsAsync()).Single(d => d.Name == "测试区域");
        Check(definition.Code.StartsWith("ATTR_") && definition.TargetKey == definition.Code, "属性键自动生成并正确关联自身匹配");
        var adminSnapshot = (await app.Snapshots.GetAsync(admin.Current.Principal))!;
        Check(adminSnapshot.Attributes[definition.Code].SetEquals(["华东","华西"]), "新增属性时超级管理员自动拥有全部选项");
        Check(!(await admin.Users.GetAsync(opId)).Attributes.Any(a => a.Key == definition.Code), "普通用户新属性默认未分配");
        await Reject(() => admin.Attributes.SaveDefinitionAsync(null,"测试区域",["x"]), "属性名称不可重复");
        foreach (var values in new string[][] { [], [""], ["a","a"], Enumerable.Range(0,9).Select(i => i.ToString()).ToArray() })
            await Reject(() => admin.Attributes.SaveDefinitionAsync(null, "非法属性", values), "定义拒绝空、重复或超过八个值：" + values.Length);
        await Reject(() => admin.Attributes.SaveDefinitionAsync(null,"坏目标",["x"],"missing"), "规则拒绝不存在的目标属性");
        AttributeInput[] Values(string? value = null) => value is null ? [new(AccessHours.Key,AccessHours.AllDay)]
            : [new(AccessHours.Key,AccessHours.AllDay),new(definition.Code,value)];
        await admin.Attributes.SaveAsync(eastId, Values("华东"));
        await admin.Attributes.SaveAsync(westId, Values("华西"));
        await Reject(() => admin.Attributes.SaveAsync(eastId, []), "不能移除必填访问时间");
        await Reject(() => admin.Attributes.SaveAsync(eastId,[new(AccessHours.Key,"8-17"),new(AccessHours.Key,"08:00-17:00")]), "服务端拒绝等价重复时间");
        await Reject(() => admin.Attributes.SaveAsync(eastId, Values("伪造值")), "服务端拒绝不在定义中的属性值");
        await Reject(() => admin.Attributes.SaveAsync(eastId,[new(AccessHours.Key,AccessHours.AllDay),new(definition.Code,"华东"),new(definition.Code,"华东")]), "服务端拒绝重复分配");
        await Reject(() => admin.Attributes.SaveAsync(eastId, Enumerable.Range(0,9).Select(i=>new AttributeInput(AccessHours.Key,$"{i}-{i+1}")).ToArray()), "服务端拒绝九组时段");
        Check((await admin.Users.GetAsync(eastId)).Attributes.Any(a=>a.Value=="华东"), "失败保存不覆盖原属性");
        var permissions = await admin.Roles.PermissionsAsync();
        Guid P(string code) => permissions.Single(p=>p.Code==code).Id;
        await Reject(() => admin.Roles.SaveAsync(null,"本人",DataScope.Self,true,[P("user:view")]), "不能保存仅本人范围");
        await Reject(() => admin.Roles.SaveAsync(null,"部门",DataScope.Department,true,[P("user:view")]), "不能保存固定部门范围");
        await Reject(() => admin.Roles.SaveAsync(null,"缺少属性",DataScope.SubjectAttributes,true,[P("user:view")]), "按主体属性必须选择具体属性");
        await admin.Roles.SaveAsync(null,"测试区域编辑",DataScope.SubjectAttributes,true,[P("user:view"),P("user:edit")],definition.Code);
        var scoped = (await admin.Roles.ListAsync()).Single(r=>r.Name=="测试区域编辑");
        await Reject(() => admin.Roles.SaveAsync(null," 测试区域编辑 ",DataScope.All,true,[]), "角色名称去空格后唯一");
        await admin.Users.SetGrantsAsync(opId,[scoped.Id],Values("华东"));
        using var op = await app.Login("rule_operator");
        var page = await op.Users.ListAsync("rule_",1,1);
        Check(page.Total==2 && page.Items.Count==1, "属性条件下推SQL，计数在分页前过滤");
        await op.Users.GetAsync(eastId);
        await Reject(() => op.Users.GetAsync(westId), "不能通过直接ID读取范围外用户");
        await Reject(() => op.Users.UpdateAsync(westId,false), "不能通过直接DI更新范围外用户");
        await op.Users.UpdateAsync(eastId,false);
        Check(!(await admin.Users.GetAsync(eastId)).User.IsEnabled, "允许范围内写操作成功");
        await admin.Users.UpdateAsync(eastId,true);
        await Reject(() => op.Attributes.SaveAsync(eastId,Values("华东")), "无属性管理权限不可修改属性");
        await Reject(() => op.Roles.ListAsync(), "普通用户不能访问角色管理");
        await Reject(() => op.Users.UpdateAsync(opId,false), "本人账号保护独立于数据范围");
        await admin.Users.SetGrantsAsync(opId,[scoped.Id],Values());
        Check(await app.Snapshots.GetAsync(op.Current.Principal) is null, "授权变更撤销旧权限快照");
        await op.Login("rule_operator",TestApp.UserPassword);
        Check((await op.Users.ListAsync()).Total==0, "所选属性缺失时数据范围为空");

        await admin.Roles.SaveAsync(null,"测试全部查看",DataScope.All,true,[P("user:view")]);
        var allRole=(await admin.Roles.ListAsync()).Single(r=>r.Name=="测试全部查看");
        await admin.Users.SetGrantsAsync(opId,[scoped.Id,allRole.Id],Values());
        await op.Login("rule_operator",TestApp.UserPassword);
        Check((await op.Users.ListAsync()).Total==(await admin.Users.ListAsync()).Total, "相同权限多角色取并集，全部覆盖属性限制");
        await Reject(()=>op.Users.UpdateAsync(westId,false),"查看全部不能扩大编辑操作的数据范围");
        await admin.Roles.SaveAsync(allRole.Id,"测试全部查看改名",DataScope.All,true,[P("user:view")]);
        Check(await app.Snapshots.GetAsync(op.Current.Principal) is null, "角色定义修改立即撤销关联用户会话");
        Check((await admin.Roles.ListAsync()).Single(r=>r.Name=="测试全部查看改名").Id==allRole.Id, "角色重命名保留主键和用户关联");
        await admin.Roles.SaveAsync(allRole.Id,"测试全部查看改名",DataScope.All,false,[P("user:view")]);
        await op.Login("rule_operator",TestApp.UserPassword);
        Check((await op.Users.ListAsync()).Total==0, "停用角色不再贡献权限范围");

        await admin.Attributes.SaveDefinitionAsync(null,"测试资格",["允许"]);
        var flag=(await admin.Attributes.DefinitionsAsync()).Single(d=>d.Name=="测试资格");
        await admin.Roles.SaveAsync(null,"测试资格查看",DataScope.SubjectAttributes,true,[P("user:view")],flag.Code);
        var flagRole=(await admin.Roles.ListAsync()).Single(r=>r.Name=="测试资格查看");
        await admin.Users.SetGrantsAsync(opId,[flagRole.Id],[..Values(),new(flag.Code,"允许")]);
        await op.Login("rule_operator",TestApp.UserPassword);
        Check((await op.Users.ListAsync()).Total==(await admin.Users.ListAsync()).Total, "具备任一值规则通过时允许全部目标");
        await Reject(()=>admin.Attributes.DeleteDefinitionAsync(flag.Id),"被角色引用的属性禁止删除");

        await admin.Roles.SaveAsync(null,"测试属性管理员",DataScope.All,true,[P("user:view"),P("attribute:manage")]);
        var manager=(await admin.Roles.ListAsync()).Single(r=>r.Name=="测试属性管理员");
        await admin.Users.SetGrantsAsync(attrAdminId,[manager.Id],Values("华东"));
        using var attributeAdmin=await app.Login("attribute_admin");
        await Reject(()=>attributeAdmin.Attributes.SaveAsync(attrAdminId,Values("华西")),"普通属性管理员也不能修改本人属性","不能修改自己的");
        await attributeAdmin.Attributes.SaveAsync(westId,Values("华东"));
        Check((await admin.Users.GetAsync(westId)).Attributes.Any(a=>a.Value=="华东"),"属性管理员能修改其他范围内用户");
        await Reject(()=>attributeAdmin.Attributes.SaveAsync(admin.Id,Values()),"普通属性管理员不能修改超管");

        await Reject(()=>admin.Attributes.SaveDefinitionAsync(definition.Id,definition.Name,["华西"],AttributeManagementService.SelfTarget),"删除已使用选项必须确认");
        await admin.Attributes.SaveDefinitionAsync(definition.Id,definition.Name,["华西"],AttributeManagementService.SelfTarget,true);
        Check(!(await admin.Users.GetAsync(eastId)).Attributes.Any(a=>a.Key==definition.Code),"确认后删除用户已失效选项");
        Check((await app.Snapshots.GetAsync(admin.Current.Principal))!.Attributes[definition.Code].SetEquals(["华西"]),"超管属性随定义更新且清理缓存");
        await admin.Roles.DeleteAsync(flagRole.Id);
        await admin.Attributes.DeleteDefinitionAsync(flag.Id);
        Check(!(await admin.Attributes.DefinitionsAsync()).Any(d=>d.Id==flag.Id),"解除引用后可删除属性和分配");

        // No-op changes must not cause needless logout.
        var before=await admin.Users.GetAsync(eastId);
        using var east=await app.Login("rule_east");
        await admin.Attributes.SaveAsync(eastId,before.Attributes);
        Check(await app.Snapshots.GetAsync(east.Current.Principal) is not null,"属性无实际变更时不撤销会话");
        await admin.Users.SetGrantsAsync(eastId,before.RoleIds,before.Attributes);
        Check(await app.Snapshots.GetAsync(east.Current.Principal) is not null,"角色无实际变更时不撤销会话");
    }
}

