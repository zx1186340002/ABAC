# IBAC/ACL （基于身份的访问控制/访问控制列表）
本质上就是给某个资源维护一份名单，记录“谁能对它做什么”  

| 人员 | 允许的操作 |
|---|---|
| 张三 | 查看、修改 |
| 李四 | 查看 |
| 王五 | 查看、修改、删除 |

# RBAC（基于角色的访问控制）思路学习

## 1.为什么需要多用户对应多种角色？
一个用户属于跨部门的工作人员所以出现一个用户拥有多个角色的情况，就比如说你在当前这个系统中你属于的是人工智能部门的软件工程师，同时你还拥有自动化部分的测试工程师的身份，这个时候你的权限就要是两个角色共同部分。  

## 2.Azure RBAC 中分配角色有三个关键要素：
1.主体--请求资源并被授予访问该资源权限的用户、组、服务主体或托管标识。  
2.角色定义--对各种Azure资源的一组权限，与分配给主体的角色相关联。它定义了具有特定角色的主体可以对资源执行的操作。    
3.作用域--定义角色提供访问的资源以及一个或多个角色的权限级别。  

| 设计方式 | 分配方式 |
|---|---|
| 把范围放进角色 | 张三 → 北京分公司订单管理员（❌） |
| 将角色与范围分开 | 张三 → 订单管理员，作用范围为北京分公司 |
 ## 3.AWS RBAC与亚马逊Cognito:（当用户范围更大的时候）

 ### 3.1 IAM 角色背后挂着权限策略
 | 概念 | 负责什么 | 示例 |
|---|---|---|
| 用户 | 谁在访问 | 张三 |
| IAM 角色 | 访问时使用的身份 | 北京文件编辑者 |
| 权限策略 Policy | 明确允许的操作和资源 | 可以读取、上传北京目录里的文件 |

### 3.2 Cognito 把“登录用户”接到这些角色上 
| 组件 | 主要职责 |
|---|---|
| **User Pool，用户池** | 管理应用用户，处理注册、登录，签发 JWT |
| **Identity Pool，身份池** | 接受已认证的身份，根据配置选择 IAM 角色，换取访问 AWS 的临时凭证 |


1.设计登录模块是因为他登录的时候可能来自于不同的平台然后实现这个登录，所以要区分登录模块。  
2.身份池AWS就可以实现身份池让这些不同的登录方式，都能接入同一套 AWS 访问机制。   
 

# ABAC（Attribute based access control）思路学习
提前设定授权规则，每次访问时，用实际属性判断是否放行

| 模型 | 示例 |
|---|---|
| ACL：列名单 | 这份文件允许**张三、李四**修改 |
| ABAC：列条件 | 这份文件允许**与文件同部门、且职位为主管的人**修改 | 

## 1.在企业级别的管理的时候必须先声明：

| 名词 | 简单意思 | 示例 |
|---|---|---|
| **NLP：自然语言策略** | 用人话写的制度 | 部门经理可以审批本部门的报销，但不能审批自己的报销 |
| **DP：数字策略** | 程序能判断的具体规则 | 检查用户职位、所属部门、报销申请人等信息 |
| **MP：元策略** | 规则之间冲突时怎么办 | 同时出现“允许”和“拒绝”时，规定拒绝优先 |
| **DPM：数字策略管理** | 管理这些规则的整套工作 | 谁能修改规则、怎样发布、验证、更新和停用 |

流程为：
```
把制度说清楚（NLP）
        ↓
确定需要哪些属性，写成可执行规则（DP）
        ↓
规定规则冲突时怎么办（MP）
        ↓
持续管理、发布和更新这些规则（DPM）
```

## 2.企业ABAC中的属性管理：
ABAC 依赖属性判断权限，所以必须保证属性含义清楚、来源可靠、及时更新，而且不能被随意修改。

### 2.1. 属性要先定义清楚

| 属性 | 含义 | 允许的值（示例） |
|---|---|---|
| 职位 | 员工当前担任的职位 | 员工、部门经理、总经理 |
| 部门编号 | 员工所属部门 | FIN、HR、IT |
| 在职状态 | 当前是否在职 | 在职、离职 |

### 2.2. 属性要由有权负责的人或系统维护
例如：
- 人事系统负责员工的部门、职位、在职状态。
- 安全部门负责员工的保密许可等级。
- 报销系统负责报销单的申请人、所属部门、审批状态。
用户不能自己把“职位”改成“总经理”，然后获得审批权限。  
原文里的“属性权威机构”，就是对某项属性有权提供和维护的可信来源。  
 
### 2.3  跨组织使用时，要统一名称或建立对应关系
组织 A：项目负责人  
组织 B：项目主管  
如果经过确认，这两个称呼在相关业务中表示相同职责，就可以
建立映射，让双方系统理解它们的对应关系。不能只是名字相近就自动认定权限相同。

### 2.4. 资源属性也要维护和保护

所属部门：财务部  
保密级别：机密  
如果有人能随意把“机密”改成“公开”，就可能绕过访问限制。  
因此，需要控制谁能修改这些属性；必要时，可以通过数字签名等方式检测文件或属性是否被篡改。新文件创建时，也要补齐权限规则所需的属性。  

### 2.5. “元属性”就是描述属性本身的信息
```
属性：
    张三的职位 = 部门经理

这个属性的元属性：
    来源 = 人事系统
    最近更新时间 = 2026-12-01
    有效期至 = 2026-12-31
```
普通属性回答：“张三是什么职位？”  
元属性回答：“这个职位信息是谁提供的？什么时候更新的？现在还有效吗？”  
系统因此不仅能检查“张三是不是经理”，还可以检查“这个经理身份是否来自可信来源、是否仍然有效”。  

## 3.企业ABAC中的访问控制机制分布

| 组件 | 简单理解 | 在例子里做什么 |
|---|---|---|
| **PAP：策略管理点** | 管规则 | 管理员在这里配置、测试“经理可以审批本部门报销，但不能审批自己的” |
| **PIP：策略信息点** | 查资料 | 提供张三的职位、部门，以及报销单的部门和申请人 |
| **PDP：策略决策点** | 做判断 | 根据规则和资料，判断这次审批是否允许 |
| **PEP：策略执行点** | 拦截或放行 | 根据判断结果，让请求进入审批业务，或者拒绝请求 |

```
张三点击“审批”
      ↓
PEP 拦住请求，先检查权限
      ↓
PDP 获取适用规则，通过 PIP 获取所需信息
      ↓
发现张三是经理，但报销申请人也是张三
      ↓
PDP 按“拒绝优先”的规则，决定拒绝
      ↓
PEP 拒绝请求，不执行审批
```

PDP 负责“决定能不能做”，PEP 负责“确保这个决定被执行”。 只有判断、没有拦截，请求仍然能执行，权限控制就不起作用。  
原文说的“集中式或分布式”，是指这些功能可以放在不同地方。例如：  
- 集中判断：财务系统、文件系统各自拦截请求，都去询问同一个权限决策服务。  
- 各自判断：规则统一管理和发布，每个系统使用自己的 PDP，在本地判断权限。  
这些“点”代表功能分工，不代表必须部署四台服务器。 小系统可以把它们放在同一个应用里。  
  

# ASP.NET Core 的实现方式

`ASP.NET Core Identity`提供用于处理身份验证、授权和标识管理的 API。 通过 API，可以使用基于 cookie 身份验证保护 Web API 后端的终结点。 基于令牌的选项适用于无法使用 Cookie 的客户端，但在使用此选项时，你负责确保令牌保持安全。 建议对基于浏览器的应用程序使用 Cookie，因为默认情况下，浏览器会自动处理它们，而不会将它们公开给 JavaScript。

## 代码演示
```
// 1.1 向容器添加 Identity 服务
builder.Services.AddAuthorization();

 // 1.2 激活 Identity API
builder.Services.AddIdentityApiEndpoints<IdentityUser>()
    .AddEntityFrameworkStores<ApplicationDbContext>();

// 1.3 映射 Identity 路由
 app.MapIdentityApi<IdentityUser>();


```

## 三种策略的具体实现方式  
| 方式 | 定义 | 判断逻辑由谁编写 | 适用场景 |
|---|---|---|---|
| `RequireClaim` | 使用框架内置要求检查声明 | 框架已经实现 | 声明存在、声明值匹配 |
| `RequireAssertion` | 使用一个返回布尔结果的函数检查条件 | 你直接写在策略配置中 | 简短的计算或组合条件 |
| 自定义 `Requirement + Handler` | 用要求描述规则，用处理程序执行检查 | 你编写独立类 | 复杂逻辑、查询数据库、规则复用 |


### 一、RequireClaim：使用框架已经写好的声明检查。
定义：检查当前用户是否具有某种声明，或者该声明的值是否属于允许列表。   
在 Program.cs 中注册：   
```
builder.Services.AddAuthorization(options =>
{
    options.AddPolicy("FinanceByClaim", policy =>
    {
        policy.RequireAuthenticatedUser();
        policy.RequireClaim("Department", "Finance");
    });
});
它检查：
用户已登录
    AND
存在 Department = Finance 声明
常见写法：
// 只检查声明是否存在，不检查值。
policy.RequireClaim("EmployeeNumber");

// 检查声明值。
policy.RequireClaim("Department", "Finance");

// 多个允许值：Finance 或 HR，任意一个即可。
policy.RequireClaim("Department", "Finance", "HR");
```
特点：代码最少，不需要自己编写检查类。 框架内部已经提供了相应的 Requirement 和 Handler。声明授权文档  
### 二、RequireAssertion：直接写一段判断函数。
定义：由开发者提供一个判断函数，返回 true 表示该要求通过，返回 false 表示该要求未满足。
同样的规则可以这样写：  
```
builder.Services.AddAuthorization(options =>
{
    options.AddPolicy("FinanceByAssertion", policy =>
    {
        policy.RequireAuthenticatedUser();

        policy.RequireAssertion(context =>
            context.User.HasClaim("Department", "Finance"));
    });
});
这里：
context.User.HasClaim("Department", "Finance")
返回 bool，供框架判断这个要求是否通过。
它比 RequireClaim 灵活，可以表达组合条件。例如：
已登录，并且是管理员，或者属于财务部门。

options.AddPolicy("ManageFinance", policy =>
{
    policy.RequireAuthenticatedUser();

    policy.RequireAssertion(context =>
        context.User.IsInRole("Admin") ||
        context.User.HasClaim("Department", "Finance"));
});
```

逻辑是：  
已经登录 AND（管理员 OR 财务部门）  
特点：不必创建独立类，适合一小段就能写清的规则。 判断过长、需要注入业务服务时，通常改用 Handler 更容易维护。
### 三、自定义 Requirement + Handler：把规则拆成独立类。   

定义：  
- Requirement 描述“需要满足什么条件”，可以携带参数。  
- Handler 执行“怎样判断条件是否满足”。  
同样的部门规则，可以拆成以下三步。  
首先定义要求：  
```
using Microsoft.AspNetCore.Authorization;

public class DepartmentRequirement(string department)
    : IAuthorizationRequirement
{
    public string Department { get; } = department;
}
例如：
new DepartmentRequirement("Finance")
表示要求用户属于财务部门。它只是保存规则参数，没有执行检查。
然后编写 Handler：
using Microsoft.AspNetCore.Authorization;

public class DepartmentHandler
    : AuthorizationHandler<DepartmentRequirement>
{
    protected override Task HandleRequirementAsync(
        AuthorizationHandlerContext context,
        DepartmentRequirement requirement)
    {
        if (context.User.HasClaim(
            "Department", requirement.Department))
        {
            context.Succeed(requirement);
        }

        return Task.CompletedTask;
    }
}
这里：
context.Succeed(requirement);
表示这项部门要求通过。
最后注册策略和 Handler：
builder.Services.AddAuthorization(options =>
{
    options.AddPolicy("FinanceByHandler", policy =>
    {
        policy.RequireAuthenticatedUser();
        policy.Requirements.Add(
            new DepartmentRequirement("Finance"));
    });
});

builder.Services.AddSingleton<
    IAuthorizationHandler, DepartmentHandler>();
这个简单例子用 RequireClaim 就足够了。 特意拆成自定义类，是为了展示它的结构。
当规则变成下面这样时，自定义 Handler 更有价值：
读取当前用户 ID
    ↓
查询数据库中的员工记录
    ↓
检查员工是否在职
    ↓
检查所属部门
    ↓
检查目标报表是否属于允许访问的区域
Handler 可以通过构造函数注入所需的数据库或业务服务。若依赖 DbContext 等作用域服务，应使用合适的作用域注册，而不是单例。
三种方式定义完成后，使用方式一致。
Blazor 路由页面使用策略名称：
@page "/finance"
@using Microsoft.AspNetCore.Authorization
@attribute [Authorize(Policy = "FinanceByClaim")]
换成另外两个策略名，也可以采用同样写法：
FinanceByAssertion
FinanceByHandler
服务器业务服务中使用：
var result = await authorizationService.AuthorizeAsync(
    user,
    resource: null,
    policyName: "FinanceByClaim");

if (!result.Succeeded)
{
    throw new UnauthorizedAccessException("没有财务访问权限。");
}

// 通过检查后，继续执行财务业务。
这里假设应用已经配置身份验证，user 来自可信的当前身份；授权服务通过依赖注入取得。
```

