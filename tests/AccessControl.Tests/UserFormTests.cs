using System.Collections;
using System.Net;
using System.Text.RegularExpressions;
using AccessControl.Components.Pages.SystemManagement.Users;
using AccessControl.Components.Pages.SystemManagement.Users.Components;
using AccessControl.Components.Pages.SystemManagement.Users.Forms;
using AccessControl.Components.Shared;
using AccessControl.Security;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Components.Rendering;
using Microsoft.AspNetCore.Components;
using Microsoft.AspNetCore.Components.Authorization;
using Microsoft.AspNetCore.Components.Web;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using static TestLog;
using static AttributeEditorTests;

internal static class UserFormTests
{
    public static async Task RunAsync(TestApp app)
    {
        using var admin=await app.Login();
        var services=admin.Services;
        var principal=admin.Current.Principal;
        services.GetRequiredService<JwtAuthenticationStateProvider>()
            .SetAuthenticationState(Task.FromResult(new AuthenticationState(principal)));
        await using var renderer=new HtmlRenderer(new RenderServices(services),services.GetRequiredService<ILoggerFactory>());
        await renderer.Dispatcher.InvokeAsync(async()=>{
            UserList users=null!;
            var root=await renderer.RenderComponentAsync<Capture<UserList>>(ParameterView.FromDictionary(new Dictionary<string,object?>{
                ["Got"]=(Action<UserList>)(x=>users=x)}));
            string Html()=>WebUtility.HtmlDecode(root.ToHtmlString());
            await Act(users,"NewUser");await Act(users,"Create");
            Check(Html().Contains("用户名须为") && Html().Contains("密码须为"),"创建表单同时显示用户名和密码错误");
            Check(!Html().Contains("部门编码"),"用户列表与创建表单无旧部门编码字段");
            Set(users,"_name","admin");Set(users,"_password",TestApp.UserPassword);
            await Act(users,"Create");
            await File.WriteAllTextAsync(Path.Combine(DirectoryPath,"duplicate-user.html"),Html());
            Check(Regex.IsMatch(Html(),"<label[^>]*>用户名<input[^>]*>\\s*<small[^>]*>用户名已存在"),"重复用户名错误紧邻输入框");
            Check(Html().Contains(TestApp.UserPassword),"创建失败保留填写内容");
            Set(users,"_name","form_created");
            await Act(users,"Create");
            Check(Html().Contains("用户已创建"),"填写正确可创建用户");
            await Act(users,"Edit",admin.Id);
            await root.QuiescenceTask;
            Check((bool)Get(users,"_editing")! && Html().Contains("本人的属性和访问时间仅供查看"), "编辑本人时属性只读");
            Check(!Html().Contains(">保存角色<") && !Html().Contains(">保存属性<") && !Html().Contains(">删除此用户<"), "本人编辑页面不显示授权保存或删除入口");
            var id = await app.Id("form_created");
            await Act(users,"Edit",id);
            await Until(()=>Html().Contains(">保存角色<") && Html().Contains(">保存属性<") && Html().Contains(">保存状态<"));
            Check(Html().Contains(">保存角色<") && Html().Contains(">保存属性<") && Html().Contains(">保存状态<"), "超级管理员编辑其他用户显示授权操作");
            UserAttributesForm form=null!;
            var formRoot=await renderer.RenderComponentAsync<Capture<UserAttributesForm>>(ParameterView.FromDictionary(new Dictionary<string,object?>{
                ["Got"]=(Action<UserAttributesForm>)(x=>form=x),
                ["Parameters"]=new Dictionary<string,object?>{
                    ["Detail"]=await admin.Users.GetAsync(id), ["Definitions"]=await admin.Users.AttributeDefinitionsAsync()}
            }));
            var defs=(AttributeEditor)Get(form,"_editor")!;
            var hours=(AccessHoursEditor)Get(defs,"_hoursEditor")!;
            Range(((IList)Get(hours,"_ranges")!)[0]!,"22:00","06:00");
            await Act(form,"Save");
            Check(WebUtility.HtmlDecode(formRoot.ToHtmlString()).Contains("结束时间必须晚于开始时间"),"用户属性错误显示在表单内");
            Check(WebUtility.HtmlDecode(formRoot.ToHtmlString()).Contains("22:00"),"属性保存失败保留输入");

        });
        await renderer.Dispatcher.InvokeAsync(async()=>{
            AuthorizeRouteView route=null!;
            var root=await renderer.RenderComponentAsync<Capture<AuthorizeRouteView>>(ParameterView.FromDictionary(new Dictionary<string,object?>{
                ["Got"]=(Action<AuthorizeRouteView>)(x=>route=x),
                ["Parameters"]=Route(typeof(AccessControl.Components.Pages.SystemManagement.Roles.Roles))
            }));
            string Html()=>WebUtility.HtmlDecode(root.ToHtmlString());
            Check(Html().Contains("permission-tree"),"路由授权允许超管进入角色页面");
            await route.SetParametersAsync(ParameterView.FromDictionary(Route(typeof(AccessControl.Components.Pages.SystemManagement.Attributes.Attributes))));
            await Until(()=>Html().Contains("属性定义与规则"));
            Check(Html().Contains("属性定义与规则") && !Html().Contains("permission-tree"),"属性路由显示独立属性页面");
            await route.SetParametersAsync(ParameterView.FromDictionary(Route(typeof(AccessControl.Components.Pages.SystemManagement.Roles.Roles))));
            await Until(()=>Html().Contains("permission-tree"));
            Check(Html().Contains("permission-tree"),"返回角色路由恢复角色管理");
            Check(!Regex.IsMatch(Html(),"<option[^>]*value=\"Self\""),"新建角色不再提供仅本人选项");
            var provider=services.GetRequiredService<JwtAuthenticationStateProvider>();
            provider.SetAuthenticationState(Task.FromResult(new AuthenticationState(new System.Security.Claims.ClaimsPrincipal(new System.Security.Claims.ClaimsIdentity()))));
            await Until(()=>Html().Contains("route-denied"));
            Check(Html().Contains("route-denied") && !Html().Contains("permission-tree"),"身份变为匿名后路由自动隐藏受保护页面");
            provider.SetAuthenticationState(Task.FromResult(new AuthenticationState(principal)));
            await Until(()=>Html().Contains("permission-tree"));
            Check(Html().Contains("permission-tree"),"恢复身份后路由重新授权显示页面");
        });
        var authorization=services.GetRequiredService<IAuthorizationService>();
        Check(!(await authorization.AuthorizeAsync(principal,admin.Id,"USER:edit-grants")).Succeeded,
            "共享策略拒绝修改本人角色");
        Check(!(await authorization.AuthorizeAsync(principal,admin.Id,"USER:edit-attributes")).Succeeded,
            "共享策略拒绝修改本人属性");
        using var noRoles=await app.Login("no_roles");
        Check(!(await noRoles.Services.GetRequiredService<IAuthorizationService>().AuthorizeAsync(noRoles.Current.Principal,null,"ADMIN:role:manage")).Succeeded,
            "普通账号不能通过角色管理页面策略");
    }
    // Subsequent authorization runs are asynchronous; initial render quiescence does not await them.
    private static async Task Until(Func<bool> ready)
    {
        var limit=DateTime.UtcNow.AddSeconds(5);
        while (!ready() && DateTime.UtcNow<limit) await Task.Delay(10);
    }
    private static Dictionary<string,object?> Route(Type page)=>new(){
        ["RouteData"]=new RouteData(page,new Dictionary<string,object?>()),
        ["DefaultLayout"]=typeof(EmptyLayout),
        ["NotAuthorized"]=(RenderFragment<AuthenticationState>)(_=>b=>b.AddContent(0,"route-denied"))
    };
    public sealed class EmptyLayout:LayoutComponentBase
    {
        protected override void BuildRenderTree(RenderTreeBuilder b)=>b.AddContent(0,Body);
    }
    private sealed class RenderServices(IServiceProvider services):IServiceProvider
    {
        private readonly TestNavigation navigation=new();
        public object? GetService(Type type)=>type==typeof(NavigationManager) ? navigation : services.GetService(type);
    }
    private sealed class TestNavigation:NavigationManager
    {
        public TestNavigation()=>Initialize("http://localhost/","http://localhost/roles");
        protected override void NavigateToCore(string uri,bool forceLoad){Uri=ToAbsoluteUri(uri).ToString();NotifyLocationChanged(false);}
    }
    private sealed class NoJs:Microsoft.JSInterop.IJSRuntime
    {
        public ValueTask<T> InvokeAsync<T>(string id,object?[]? args)=>ValueTask.FromResult(default(T)!);
        public ValueTask<T> InvokeAsync<T>(string id,CancellationToken token,object?[]? args)=>ValueTask.FromResult(default(T)!);
    }
}

