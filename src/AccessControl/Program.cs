using AccessControl.Data;
using AccessControl.Extensions;

var builder = WebApplication.CreateBuilder(args);

var dataPath = builder.EnsureAppDataDirectory();

builder.Services
    //注册的时候并不影响运行所以配置顺序无所谓  
    .AddAccessControlSecurity(builder.Configuration, builder.Environment, dataPath)
    //配置好了JWT的HTTP请求的配置文件
    .AddAccessControlCoreServices(builder.Configuration)
    .AddAccessControlBlazor();


var app = builder.Build();

await DatabaseInitializer.InitializeAsync(app.Services, app.Configuration, app.Environment);
await DemoDataInitializer.InitializeAsync(app.Services, app.Configuration, app.Environment);
//数据库初始化  


app.UseAccessControlPipeline()
   .MapAccessControlEndpoints();

app.Run();

public partial class Program;
