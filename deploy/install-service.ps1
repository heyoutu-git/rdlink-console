# install-service.ps1 —— 把 RDLink 控制台注册为 Windows 服务（NSSM）
#
# 与现有 hbbs / hbbr 的部署形态保持一致（同样由 NSSM 托管），
# 好处是：开机自启、崩溃自动重启、日志重定向，且不与桌面会话耦合。
#
# 用法（管理员 PowerShell）：
#   .\install-service.ps1 `
#       -BinPath "C:\rdlink-console\rdlink-console.exe" `
#       -NssmPath "C:\rdlink-console\nssm.exe" `
#       -JwtSecret "<至少 32 字节的随机串>" `
#       -AdminUser "admin" -AdminPassword "<初始口令>"
#
# 卸载：.\install-service.ps1 -Uninstall

[CmdletBinding()]
param(
    [string]$ServiceName = 'RDLinkConsole',
    [string]$BinPath,
    [string]$NssmPath = 'nssm.exe',
    [string]$DataDir,
    [int]$ListenPort = 21114,
    [string]$ListenHost = '127.0.0.1',
    [string]$TrustedProxyCIDRs = '127.0.0.1/32',
    [string]$JwtSecret,
    [string]$AdminUser,
    [string]$AdminPassword,
    [switch]$Uninstall
)

$ErrorActionPreference = 'Stop'

function Assert-Admin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $p = New-Object Security.Principal.WindowsPrincipal($id)
    if (-not $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Please run this script from an elevated (Administrator) PowerShell.'
    }
}

Assert-Admin

# ---------- 卸载 ----------
if ($Uninstall) {
    Write-Host "Stopping and removing service '$ServiceName' ..."
    & $NssmPath stop $ServiceName confirm 2>$null | Out-Null
    & $NssmPath remove $ServiceName confirm 2>$null | Out-Null
    Write-Host "Done. Data directory was NOT deleted - remove it manually if needed."
    exit 0
}

# ---------- 参数校验 ----------
if (-not $BinPath) { throw '-BinPath is required.' }
if (-not (Test-Path $BinPath)) { throw "Binary not found: $BinPath" }
if (-not $JwtSecret) { throw '-JwtSecret is required (>= 32 bytes). Never reuse a placeholder value.' }
if ($JwtSecret.Length -lt 32) { throw "-JwtSecret must be at least 32 bytes (got $($JwtSecret.Length))." }
if (-not (Get-Command $NssmPath -ErrorAction SilentlyContinue)) {
    throw "nssm.exe not found at '$NssmPath'. Download NSSM or pass -NssmPath with its full path."
}

$binDir = Split-Path -Parent (Resolve-Path $BinPath)
if (-not $DataDir) { $DataDir = Join-Path $binDir 'data' }
if (-not (Test-Path $DataDir)) { New-Item -ItemType Directory -Path $DataDir | Out-Null }

# ---------- 服务环境变量 ----------
# NSSM 的 AppEnvironmentExtra 接受换行分隔的 KEY=VALUE 列表。
# 注意：这里把密钥写进服务配置（注册表），属于敏感位置 ——
# 控制台数据的读取权限应与该注册表项的读取权限保持同级。
$env = @(
    "RDLINK_CONSOLE_LISTEN=${ListenHost}:${ListenPort}",
    "RDLINK_CONSOLE_TRUSTED_PROXY_CIDRS=$TrustedProxyCIDRs",
    "RDLINK_CONSOLE_DB_DRIVER=sqlite",
    "RDLINK_CONSOLE_DB_DSN=$DataDir\console.db",
    "RDLINK_CONSOLE_JWT_SECRET=$JwtSecret",
    "RDLINK_CONSOLE_LOG_LEVEL=info",
    "RDLINK_CONSOLE_LOG_FORMAT=json"
)
if ($AdminUser) {
    $env += "RDLINK_CONSOLE_BOOTSTRAP_ADMIN_USER=$AdminUser"
}
if ($AdminPassword) {
    $env += "RDLINK_CONSOLE_BOOTSTRAP_ADMIN_PASSWORD=$AdminPassword"
}

$envBlock = ($env -join "`n")

# ---------- 幂等安装 ----------
$existing = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
if ($existing) {
    Write-Host "Service '$ServiceName' already exists - updating configuration ..."
} else {
    Write-Host "Installing service '$ServiceName' ..."
    & $NssmPath install $ServiceName $BinPath | Out-Null
}

& $NssmPath set $ServiceName Application $BinPath                          | Out-Null
& $NssmPath set $ServiceName AppDirectory (Split-Path -Parent $BinPath)     | Out-Null
& $NssmPath set $ServiceName AppEnvironmentExtra $envBlock                  | Out-Null
& $NssmPath set $ServiceName Start SERVICE_AUTO_START                       | Out-Null
& $NssmPath set $ServiceName AppStdout "$binDir\logs\console.out.log"       | Out-Null
& $NssmPath set $ServiceName AppStderr "$binDir\logs\console.err.log"       | Out-Null
& $NssmPath set $ServiceName AppRotateFiles 1                               | Out-Null
& $NssmPath set $ServiceName AppRotateBytes 10485760                        | Out-Null
& $NssmPath set $ServiceName AppExit Default Restart                        | Out-Null
& $NssmPath set $ServiceName AppRestartDelay 5000                           | Out-Null

New-Item -ItemType Directory -Force -Path (Join-Path $binDir 'logs') | Out-Null

Write-Host "Starting service ..."
& $NssmPath start $ServiceName | Out-Null
Start-Sleep -Seconds 2

$svc = Get-Service -Name $ServiceName
Write-Host ""
Write-Host "Service status: $($svc.Status)"
Write-Host "Listen address: http://${ListenHost}:${ListenPort}"
Write-Host "Data directory: $DataDir"
Write-Host ""
Write-Host "Health check:"
try {
    $r = Invoke-RestMethod -Uri "http://${ListenHost}:${ListenPort}/healthz" -TimeoutSec 5
    Write-Host "  $($r | ConvertTo-Json -Compress)"
} catch {
    Write-Host "  WARNING: health check failed - check $binDir\logs\console.err.log"
}

if ($AdminUser -and -not $AdminPassword) {
    Write-Host ""
    Write-Host "NOTE: no bootstrap password was supplied, so a random one was generated"
    Write-Host "      and printed ONCE to the console output log. Retrieve it from"
    Write-Host "      $binDir\logs\console.err.log and change it immediately after login."
}

Write-Host ""
Write-Host "Reminder: expose this service only through a reverse proxy with TLS,"
Write-Host "          and keep RDLINK_CONSOLE_TRUSTED_PROXY_CIDRS limited to the proxy subnet."
