param([int]$Port = 5190)
$previousEnvironment = $env:ASPNETCORE_ENVIRONMENT
$demoExitCode = 1
Push-Location (Join-Path $PSScriptRoot 'src/AccessControl')
try {
    $env:ASPNETCORE_ENVIRONMENT = 'Development'
    Write-Host "演示地址：http://localhost:$Port；账号及测试步骤见 DEMO.md。使用独立的 App_Data/auth-demo.db。"
    dotnet run -c Release --no-launch-profile -- --urls "http://localhost:$Port" --Demo:Enabled=true '--ConnectionStrings:AuthDatabase=Data Source=App_Data/auth-demo.db;Foreign Keys=True;Default Timeout=30'
    $demoExitCode = $LASTEXITCODE
}
finally {
    $env:ASPNETCORE_ENVIRONMENT = $previousEnvironment
    Pop-Location
}
exit $demoExitCode
