using AccessControl.Security;

namespace AccessControl.Components.Shared;

// 同一套校验用于失焦和保存；后端错误通过字段标识回到输入框，不匹配错误文案。
public sealed class FieldErrors
{
    private readonly Dictionary<string, string> errors = [];
    public string? this[string field] => errors.GetValueOrDefault(field);
    public bool Any => errors.Count > 0;
    public string Invalid(string field) => errors.ContainsKey(field) ? "true" : "false";
    public void Clear() => errors.Clear();
    public void Clear(string field) => errors.Remove(field);
    public void Set(string field, string message) => errors[field] = message;
    public bool Capture(AppException exception)
    {
        if (exception.Field is null) return false;
        Set(exception.Field, exception.Message);
        return true;
    }
    public void Check(string field, Action validate, bool onlyIfInvalid = false)
    {
        if (onlyIfInvalid && !errors.ContainsKey(field)) return;
        errors.Remove(field);
        try { validate(); }
        catch (AppException ex) { errors[field] = ex.Message; }
    }
}
