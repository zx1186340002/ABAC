param()
$ErrorActionPreference = 'Stop'
$projectRoot = Split-Path -Parent $PSScriptRoot
$dockerCommand = Get-Command docker -ErrorAction SilentlyContinue
$dockerExe = if ($dockerCommand) { $dockerCommand.Source } else {
    @(
        "$env:LOCALAPPDATA\Programs\DockerDesktop\resources\bin\docker.exe",
        "$env:ProgramFiles\Docker\Docker\resources\bin\docker.exe"
    ) | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
}
if (-not $dockerExe) { throw '请先安装 Docker Desktop，并启用 Linux containers。' }
& $dockerExe compose -f (Join-Path $projectRoot 'compose.yaml') up -d --wait
if ($LASTEXITCODE -ne 0) { throw 'Redis 启动失败，请确认 Docker Desktop 已运行。' }
& $dockerExe exec abac-auth-redis redis-cli ping
if ($LASTEXITCODE -ne 0) { throw 'Redis 连通性检查失败。' }
Write-Host 'Redis 已就绪：127.0.0.1:6380（仅本机可访问）。'
