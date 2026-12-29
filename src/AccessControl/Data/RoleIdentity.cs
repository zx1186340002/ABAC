using System.Text;
using AccessControl.Security;

namespace AccessControl.Data;

public static class RoleIdentity
{
    public static string NormalizeName(string name)
    {
        name = name.Trim();
        try { name = name.Normalize(NormalizationForm.FormC); }
        catch (ArgumentException) { throw new AppException("角色名称包含无效字符。", "Name"); }
        if (name.Length is < 1 or > 64 || name.Any(char.IsControl))
            throw new AppException("角色名称必填，长度为 1～64 字符，不能包含控制字符。", "Name");
        return name;
    }

    // 完整 UTF-8 字节转十六进制，不截断；现有 Code 唯一索引同时约束规范化名称。
    public static string CodeFor(string name) => "ROLE_" + Convert.ToHexString(
        Encoding.UTF8.GetBytes(NormalizeName(name).ToUpperInvariant().Normalize(NormalizationForm.FormC)));
}
