<#
.SYNOPSIS
wsguard 安装脚本（Windows）：下载源码，编译，安装，删除源码和编译工具，再交互式生成配置。

.DESCRIPTION
先下载成文件再运行，不要直接管道给 iex：

  irm https://raw.githubusercontent.com/K4NAgod/wsguard/main/install.ps1 -OutFile install.ps1
  powershell -ExecutionPolicy Bypass -File install.ps1

下载的一切都放在一个临时目录里，无论成功、失败还是中断都会删除。
环境变量 GOPROXY、GOSUMDB、HTTPS_PROXY 照常生效。

.PARAMETER Dir
程序的安装目录。管理员默认 Program Files\wsguard，其他用户默认 %LOCALAPPDATA%\Programs\wsguard。
.PARAMETER ConfigDir
配置目录。管理员默认 ProgramData\wsguard，其他用户默认 %LOCALAPPDATA%\wsguard。
.PARAMETER Ref
要编译的分支、标签或提交。
.PARAMETER NoConfig
只安装程序，不进行配置。
.PARAMETER Yes
不提问，全部用默认值，也不进行配置。
#>
[CmdletBinding()]
param(
    [string]$Dir,
    [string]$ConfigDir,
    [string]$Ref = 'main',
    [switch]$NoConfig,
    [switch]$Yes
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue' # 进度条会让 5.1 的下载慢很多
$repo = 'K4NAgod/wsguard'
$wintun = @{
    Url    = 'https://www.wintun.net/builds/wintun-0.14.1.zip'
    Sha256 = '07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51'
}
$oldEnv = @{}

function Write-Step([string]$Text) { Write-Host "`n==> $Text" -ForegroundColor Cyan }

function Read-Answer([string]$Question, [string]$Default) {
    if ($Yes) { return $Default }
    $a = Read-Host "$Question [$Default]"
    if ($a.Trim()) { $a.Trim() } else { $Default }
}

# 修改环境变量，并记下原值以便最后还原：脚本可能在用户自己的会话里运行。
function Set-TempEnv([string]$Name, [string]$Value) {
    if (-not $oldEnv.ContainsKey($Name)) { $oldEnv[$Name] = [Environment]::GetEnvironmentVariable($Name) }
    [Environment]::SetEnvironmentVariable($Name, $Value)
}

function Get-File([string]$Url, [string]$Path, [int]$Timeout = 600) {
    $opt = @{ Uri = $Url; OutFile = $Path; UseBasicParsing = $true; TimeoutSec = $Timeout }
    # 5.1 不认识这个环境变量，也只支持 http 代理。
    if ($env:HTTPS_PROXY -match '^(https?://)?[^/]+/?$') {
        $opt.Proxy = if ($Matches[1]) { $env:HTTPS_PROXY } else { "http://$env:HTTPS_PROXY" }
    }
    Invoke-WebRequest @opt
}

function Test-Url([string]$Url) {
    try { Get-File $Url (Join-Path $tmp 'probe') 6; $true } catch { $false }
}

function Expand-Zip([string]$Zip, [string]$Destination) {
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    [IO.Compression.ZipFile]::ExtractToDirectory($Zip, $Destination)
}

function Assert-Hash([string]$Path, [string]$Sha256) {
    if ((Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash -ne $Sha256) { throw "$(Split-Path $Path -Leaf) 的校验值不符。" }
}

# 已有的 Go 只要不低于 1.21，就能自动取得项目要求的版本，而且会放进临时目录。
function Find-Go {
    # 从第一次运行 go 起，它的统计信息就只写到临时目录；用户的 Go 设置仍从原处读取。
    if (-not $env:GOENV) { Set-TempEnv 'GOENV' (Join-Path $env:APPDATA 'go\env') }
    Set-TempEnv 'APPDATA' "$tmp\config"
    $null = New-Item -ItemType Directory -Force "$tmp\config\go\telemetry"
    Set-Content -LiteralPath "$tmp\config\go\telemetry\mode" -Value 'off' -Encoding ascii
    Set-TempEnv 'GOTOOLCHAIN' 'local'
    $candidates = @((Get-Command go.exe -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1).Source,
        (Join-Path $env:ProgramFiles 'Go\bin\go.exe'))
    foreach ($go in $candidates) {
        if (-not $go -or -not (Test-Path -LiteralPath $go)) { continue }
        if ((& $go env GOVERSION) -match '^go1\.(\d+)' -and [int]$Matches[1] -ge 21) {
            Write-Host "使用已有的 Go：$go（1.$($Matches[1])）"
            return $go
        }
    }
    Write-Step '下载 Go 编译器（仅用于本次编译）'
    foreach ($site in 'https://go.dev/dl', 'https://golang.google.cn/dl') {
        try {
            $json = Join-Path $tmp 'go.json'
            Get-File "$site/?mode=json" $json 15
            $release = @(Get-Content -LiteralPath $json -Raw | ConvertFrom-Json | ForEach-Object { $_ })[0]
            $file = $release.files | Where-Object { $_.os -eq 'windows' -and $_.arch -eq $arch -and $_.kind -eq 'archive' }
            Write-Host "$site/$($file.filename)"
            $zip = Join-Path $tmp 'go.zip'
            Get-File "$site/$($file.filename)" $zip
        } catch {
            Write-Host "  失败：$_"
            continue
        }
        Assert-Hash $zip $file.sha256
        Expand-Zip $zip $tmp
        Remove-Item -LiteralPath $zip
        return Join-Path $tmp 'go\bin\go.exe'
    }
    throw '无法下载 Go。请检查网络，或先自行安装 Go 1.21 以上版本。'
}

# 让 Go 只在临时目录里写文件，并且不受用户的 Go 设置影响。
function Initialize-Go([string]$Go) {
    $default = 'https://proxy.golang.org,direct'
    $proxy = & $Go env GOPROXY
    $sumdb = & $Go env GOSUMDB
    if (-not $proxy -or $proxy -eq $default) {
        $proxy = if (Test-Url 'https://proxy.golang.org/golang.org/x/net/@v/list') { $default } else { 'https://goproxy.cn,direct' }
    }
    Write-Host "Go 模块代理：$proxy"
    foreach ($n in 'GOROOT', 'GOBIN', 'GOEXPERIMENT', 'GO111MODULE') { Set-TempEnv $n $null }
    $set = @{
        GOPROXY = $proxy; GOSUMDB = $(if ($sumdb) { $sumdb } else { 'sum.golang.org' }); GOTOOLCHAIN = 'auto'; GOENV = 'off'; GOWORK = 'off'
        GOPATH = "$tmp\gopath"; GOMODCACHE = "$tmp\mod"; GOCACHE = "$tmp\cache"; GOTMPDIR = $tmp
        GOFLAGS = '-modcacherw'; CGO_ENABLED = '0'; GOOS = 'windows'; GOARCH = $arch
    }
    foreach ($n in $set.Keys) { Set-TempEnv $n $set[$n] }
    # Go 不读取 Windows 的系统代理设置，这里替它转换。
    if (-not $env:HTTPS_PROXY) {
        $uri = [Uri]'https://proxy.golang.org'
        $p = [Net.WebRequest]::GetSystemWebProxy().GetProxy($uri)
        if ($p -and $p.Host -ne $uri.Host) { Set-TempEnv 'HTTPS_PROXY' $p.AbsoluteUri }
    }
}

function Build-Wsguard([string]$Go) {
    $flags = '-trimpath', '-ldflags=-s -w'
    $exe = Join-Path $tmp 'wsguard.exe'
    Write-Step "下载源码（$Ref）"
    $zip = Join-Path $tmp 'src.zip'
    try { Get-File "https://github.com/$repo/archive/$Ref.zip" $zip } catch { $zip = $null; Write-Host "  $_" }
    if ($zip) {
        Expand-Zip $zip (Join-Path $tmp 'src')
        Push-Location (Get-ChildItem -LiteralPath (Join-Path $tmp 'src') -Directory)[0].FullName
        try {
            Write-Step '编译（可能需要几分钟）'
            & $Go build @flags -o $exe ./cmd/wsguard
            if ($LASTEXITCODE) { throw '编译失败。' }
        } finally { Pop-Location }
    } else {
        Write-Host '无法从 GitHub 下载，改从 Go 模块代理获取。'
        Write-Step '编译（可能需要几分钟）'
        Push-Location $tmp
        try {
            & $Go install @flags "github.com/$repo/cmd/wsguard@$Ref"
            if ($LASTEXITCODE) { throw '获取源码或编译失败。' }
        } finally { Pop-Location }
        # 交叉编译时，Go 会多加一层目录。
        Move-Item -LiteralPath (Get-ChildItem -LiteralPath "$tmp\gopath\bin" -Recurse -Filter wsguard.exe).FullName $exe
    }
    return $exe
}

function Remove-Temp {
    # Go 工具链的文件和目录是只读的，要先去掉这个属性；杀毒软件可能还占用着刚生成的文件，
    # 所以多试几次；\\?\ 前缀用于超长路径。
    foreach ($i in 1..10) {
        if (-not (Test-Path -LiteralPath $tmp)) { return }
        try {
            foreach ($f in [IO.Directory]::EnumerateFileSystemEntries("\\?\$tmp", '*', 'AllDirectories')) {
                [IO.File]::SetAttributes($f, 'Normal')
            }
            [IO.Directory]::Delete("\\?\$tmp", $true)
        } catch { Start-Sleep -Milliseconds 500 }
    }
    if (Test-Path -LiteralPath $tmp) { Write-Warning "未能完全删除临时目录，请手动删除：$tmp" }
}

# 配置里有私钥：只允许系统、管理员和当前用户读取。
function New-PrivateDirectory([string]$Path) {
    if (Test-Path -LiteralPath $Path) { return }
    $null = New-Item -ItemType Directory -Force $Path
    $me = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    $null = icacls.exe $Path /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' "*${me}:(OI)(CI)F"
    if ($LASTEXITCODE) { throw "无法设置 $Path 的权限。" }
}

if ([Environment]::OSVersion.Platform -ne 'Win32NT') { throw '这个脚本用于 Windows，Linux 请用 install.sh。' }
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
# 从注册表读取真实的处理器类型；环境变量在模拟运行的 PowerShell 里不准。
$cpu = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Environment').PROCESSOR_ARCHITECTURE
$arch = @{ AMD64 = 'amd64'; ARM64 = 'arm64'; x86 = '386' }[$cpu]
if (-not $arch) { throw "不支持的处理器：$cpu" }
Write-Host "系统：Windows $([Environment]::OSVersion.Version)，$arch"

$admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if ($admin) {
    $defaultDir, $defaultConfig = (Join-Path $env:ProgramFiles 'wsguard'), (Join-Path $env:ProgramData 'wsguard')
} else {
    $defaultDir, $defaultConfig = (Join-Path $env:LOCALAPPDATA 'Programs\wsguard'), (Join-Path $env:LOCALAPPDATA 'wsguard')
}
if (-not $Dir) { $Dir = Read-Answer '程序安装到' $defaultDir }
$Dir = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Dir)
$target = Join-Path $Dir 'wsguard.exe'
$null = New-Item -ItemType Directory -Force $Dir
if (Test-Path -LiteralPath $target) {
    try { [IO.File]::Open($target, 'Open', 'ReadWrite', 'None').Close() } catch { throw "无法替换 $target，请先停止正在运行的 wsguard。" }
}

$tmp = Join-Path ([IO.Path]::GetTempPath()) ('wsguard-' + [IO.Path]::GetRandomFileName().Substring(0, 8))
$null = New-Item -ItemType Directory $tmp
$tmp = (Get-Item -LiteralPath $tmp).FullName
try {
    $dll = Join-Path $Dir 'wintun.dll'
    if (-not (Test-Path -LiteralPath $dll)) {
        Write-Step '下载 wintun（WireGuard 官方的虚拟网卡驱动）'
        $zip = Join-Path $tmp 'wintun.zip'
        Get-File $wintun.Url $zip
        Assert-Hash $zip $wintun.Sha256
        Expand-Zip $zip (Join-Path $tmp 'wt')
    }
    Push-Location $tmp # 以免当前目录的 go.mod 让 Go 去下载别的版本
    try {
        $go = Find-Go
        Initialize-Go $go
    } finally { Pop-Location }
    $exe = Build-Wsguard $go
    Copy-Item -LiteralPath $exe $target -Force
    if (-not (Test-Path -LiteralPath $dll)) {
        $sub = if ($arch -eq '386') { 'x86' } else { $arch }
        Copy-Item -LiteralPath (Join-Path $tmp "wt\wintun\bin\$sub\wintun.dll") $dll
    }
} finally {
    foreach ($n in $oldEnv.Keys) { [Environment]::SetEnvironmentVariable($n, $oldEnv[$n]) }
    Write-Step '删除源码和编译工具'
    Remove-Temp
}
Write-Host "已安装 $target"

if ($NoConfig -or $Yes) {
    if (-not $ConfigDir) { $ConfigDir = $defaultConfig }
    Write-Host "生成配置：& '$target' init -dir '$ConfigDir'"
    return
}
Write-Step '配置'
if (-not $ConfigDir) { $ConfigDir = Read-Answer '配置保存到' $defaultConfig }
$ConfigDir = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($ConfigDir)
if ((Test-Path (Join-Path $ConfigDir '*.conf')) -and (Read-Answer "$ConfigDir 中已有配置，要重新配置吗 (y/N)" 'n') -notmatch '^[Yy]') {
    Write-Host '保留现有配置。'
    return
}
New-PrivateDirectory $ConfigDir
& $target init -dir $ConfigDir
if ($LASTEXITCODE) { throw "配置没有完成。稍后可运行：& '$target' init -dir '$ConfigDir'" }
