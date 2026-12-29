using System.Collections;
using System.Net;
using System.Reflection;
using AccessControl.Components.Pages.SystemManagement.Users.Components;
using AccessControl.Components.Shared;
using Microsoft.AspNetCore.Components;
using Microsoft.AspNetCore.Components.Rendering;
using Microsoft.AspNetCore.Components.Web;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using static TestLog;

internal static class AttributeEditorTests
{
    public static async Task RunAsync()
    {
        using var services=new ServiceCollection().AddLogging().BuildServiceProvider();
        await using var renderer=new HtmlRenderer(services,services.GetRequiredService<ILoggerFactory>());
        await renderer.Dispatcher.InvokeAsync(async()=>{
            AccessHoursEditor hours=null!;
            var root=await renderer.RenderComponentAsync<Capture<AccessHoursEditor>>(ParameterView.FromDictionary(new Dictionary<string,object?>{
                ["Got"]=(Action<AccessHoursEditor>)(x=>hours=x)}));
            var ranges=(IList)Get(hours,"_ranges")!;
            await Act(hours,"Add");
            Check(ranges.Count==1,"时间初始空行不能连续新增");
            Range(ranges[0]!,"08:00","08:00");
            Check(!hours.Validate(),"时间结束必须大于开始");
            Check(WebUtility.HtmlDecode(root.ToHtmlString()).Contains("结束时间必须晚于开始时间"),"错误紧邻时间输入显示");
            Range(ranges[0]!,"08:00","17:00");await Act(hours,"Add");
            Check(ranges.Count==2,"添加时段只追加起止时间一组");
            await Act(hours,"Add");Check(ranges.Count==2,"上一组为空时不能再新增");
            Range(ranges[1]!,"08:00","17:00");
            Check(!hours.Validate(),"时间组件拒绝重复时段");
            Range(ranges[1]!,"17:00","18:00");
            Check(hours.Validate(),"相邻但不重复的时段可以保存");
            for(var i=2;i<8;i++){await Act(hours,"Add");Range(ranges[i]!, $"{i:D2}:00",$"{i+1:D2}:00");}
            await Act(hours,"Add");Check(ranges.Count==8,"时间组件最多八组");

            AttributeValueList values=null!;
            var valuesRoot=await renderer.RenderComponentAsync<Capture<AttributeValueList>>(ParameterView.FromDictionary(new Dictionary<string,object?>{
                ["Got"]=(Action<AttributeValueList>)(x=>values=x),
                ["Parameters"]=new Dictionary<string,object?>{["Values"]=new[]{"华东"},["Choices"]=new[]{"华东","华西","华南"}}
            }));
            await Act(values,"Add");
            var rows=(IList)Get(values,"_rows")!;
            var html=WebUtility.HtmlDecode(valuesRoot.ToHtmlString());
            Check(rows.Count==2 && System.Text.RegularExpressions.Regex.Matches(html, "<option[^>]*value=\"华东\"").Count==1,"其他下拉框移除已选择的值");
            await Act(values,"Add");Check(rows.Count==2,"属性上一行为空不能连续添加");
            rows[1]!.GetType().GetProperty("Value")!.SetValue(rows[1],"华东");
            Check(!values.Validate(),"属性组件拒绝重复值");
            rows[1]!.GetType().GetProperty("Value")!.SetValue(rows[1],"华西");
            Check(values.Validate(),"属性组件允许不同的已定义值");
            await Act(values,"Add");
            rows[2]!.GetType().GetProperty("Value")!.SetValue(rows[2],"华南");
            await Act(values,"Add");Check(rows.Count==3,"选项耗尽后不能新增空行");
        });
    }
    internal static object? Get(object instance,string field)=>instance.GetType().GetField(field,BindingFlags.NonPublic|BindingFlags.Instance)!.GetValue(instance);
    internal static void Set(object instance,string field,object value)=>instance.GetType().GetField(field,BindingFlags.NonPublic|BindingFlags.Instance)!.SetValue(instance,value);
    internal static void Range(object row,string start,string end){row.GetType().GetProperty("Start")!.SetValue(row,start);row.GetType().GetProperty("End")!.SetValue(row,end);}
    internal static async Task Act(ComponentBase component,string method,params object[] args)
    {
        if(component.GetType().GetMethod(method,BindingFlags.Instance|BindingFlags.NonPublic)!.Invoke(component,args) is Task task) await task;
        typeof(ComponentBase).GetMethod("StateHasChanged",BindingFlags.Instance|BindingFlags.NonPublic)!.Invoke(component,null);
    }
    public sealed class Capture<T>:ComponentBase where T:IComponent
    {
        [Parameter]public Action<T> Got{get;set;}=null!;
        [Parameter]public Dictionary<string,object?> Parameters{get;set;}=[];
        protected override void BuildRenderTree(RenderTreeBuilder b){b.OpenComponent<T>(0);b.AddMultipleAttributes(1,Parameters.Select(p=>new KeyValuePair<string,object>(p.Key,p.Value!)));b.AddComponentReferenceCapture(2,x=>Got((T)x));b.CloseComponent();}
    }
}

