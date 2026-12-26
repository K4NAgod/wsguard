<#
.SYNOPSIS
wsguard 安装和管理脚本（Windows）。首次运行时下载源码、编译、安装、配置并注册系统服务；已安装时进入管理菜单。

.DESCRIPTION
先下载成文件再运行，不要直接管道给 iex：

  irm https://raw.githubusercontent.com/K4NAgod/wsguard/main/install.ps1 -OutFile install.ps1
  powershell -ExecutionPolicy Bypass -File install.ps1

编译所需的一切都放在一个临时目录里，无论成功、失败还是中断都会删除。
环境变量 GOPROXY、GOSUMDB、HTTPS_PROXY 照常生效。

.PARAMETER Command
install    安装；已安装时等同于 update
update     更新到最新版本，服务会自动重启，新版本无法启动时自动恢复旧版本
config     修改配置；还没有配置时生成
service    注册系统服务并开机启动，或更换服务使用的配置
start, stop, restart, status  控制服务，查看状态和日志
uninstall  卸载
不带命令时，未安装则安装，已安装则打开菜单。
.PARAMETER Dir
程序的安装目录。管理员默认 Program Files\wsguard，其他用户默认 %LOCALAPPDATA%\Programs\wsguard。
.PARAMETER ConfigDir
配置目录。管理员默认 ProgramData\wsguard，其他用户默认 %LOCALAPPDATA%\wsguard。
.PARAMETER Ref
要编译的分支、标签或提交。
.PARAMETER Force
已是最新版时也重新编译。
.PARAMETER NoConfig
安装后不进行配置，也不注册服务。
.PARAMETER Purge
卸载时连同配置和密钥一起删除。
.PARAMETER Yes
不提问，全部用默认值。
#>
[CmdletBinding(PositionalBinding = $false)]
param(
    [Parameter(Position = 0)]
    [ValidateSet('', 'install', 'update', 'config', 'service', 'start', 'stop', 'restart', 'status', 'uninstall')]
    [string]$Command = '',
    [string]$Dir,
    [string]$ConfigDir,
    [string]$Ref = 'main',
    [switch]$Force,
    [switch]$NoConfig,
    [switch]$Purge,
    [switch]$Yes
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue' # 进度条会让 5.1 的下载慢很多
$repo = 'K4NAgod/wsguard'
$svc = 'wsguard'
$wintun = @{
    Url    = 'https://www.wintun.net/builds/wintun-0.14.1.zip'
    Sha256 = '07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51'
}
$oldEnv = @{}
$utf8 = New-Object Text.UTF8Encoding $false

function Write-Step([string]$Text) { Write-Host "`n==> $Text" -ForegroundColor Cyan }

function Read-Answer([string]$Question, [string]$Default) {
    if ($Yes) { return $Default }
    $a = Read-Host "$Question [$Default]"
    if ($a.Trim()) { $a.Trim() } else { $Default }
}

function Confirm-Answer([string]$Question, [string]$Default) { (Read-Answer "$Question (y/n)" $Default) -match '^[Yy]' }

function Resolve-FullPath([string]$Path) { $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path) }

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

# 取得源码目录和版本号（提交的前 12 位）；GitHub 不通时目录为空。
function Get-Source {
    Write-Step "下载源码（$Ref）"
    $zip = Join-Path $tmp 'src.zip'
    try { Get-File "https://github.com/$repo/archive/$Ref.zip" $zip } catch { Write-Host "  $_"; return @{ Dir = $null; Version = '' } }
    # GitHub 把提交号写在压缩包末尾的注释里。
    $bytes = [IO.File]::ReadAllBytes($zip)
    $tail = [Text.Encoding]::ASCII.GetString($bytes, [Math]::Max(0, $bytes.Length - 40), [Math]::Min(40, $bytes.Length))
    $version = if ($tail -match '^[0-9a-f]{40}$') { $tail.Substring(0, 12) } else { '' }
    Expand-Zip $zip (Join-Path $tmp 'src')
    @{ Dir = @(Get-ChildItem -LiteralPath (Join-Path $tmp 'src') -Directory)[0].FullName; Version = $version }
}

function Get-SourceFromProxy([string]$Go) {
    Write-Host '无法从 GitHub 下载，改从 Go 模块代理获取。'
    Push-Location $tmp
    try { $text = (& $Go mod download -json "github.com/$repo@$Ref") -join "`n" } finally { Pop-Location }
    if ($LASTEXITCODE) { throw "获取源码失败。$text" }
    $m = $text | ConvertFrom-Json
    @{ Dir = $m.Dir; Version = $(if ($m.Version -match '-([0-9a-f]{12})$') { $Matches[1] } else { $m.Version }) }
}

function Build-Wsguard([string]$Go, $Source) {
    $exe = Join-Path $tmp 'wsguard.exe'
    $version = if ($Source.Version) { $Source.Version } else { $Ref }
    Write-Step '编译（可能需要几分钟）'
    Push-Location -LiteralPath $Source.Dir
    try {
        & $Go build -trimpath "-ldflags=-s -w -X main.version=$version" -o $exe ./cmd/wsguard
        if ($LASTEXITCODE) { throw '编译失败。' }
        # 图形界面要控制系统服务，所以只随管理员安装。
        if ($admin -and (Test-Path cmd\wsguard-gui)) {
            & $Go build -trimpath '-ldflags=-s -w -H=windowsgui' -o (Join-Path $tmp 'wsguard-gui.exe') ./cmd/wsguard-gui
            if ($LASTEXITCODE) { throw '编译图形界面失败。' }
        }
    } finally { Pop-Location }
    $exe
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

function Test-Installed { Test-Path -LiteralPath $target }

# 旧版程序没有 version 命令，只会把用法写到标准错误。
function Get-CurrentVersion {
    $p = New-Object Diagnostics.Process
    $p.StartInfo = New-Object Diagnostics.ProcessStartInfo $target, 'version'
    $p.StartInfo.UseShellExecute = $false
    $p.StartInfo.RedirectStandardOutput = $true
    $p.StartInfo.RedirectStandardError = $true
    $p.StartInfo.CreateNoWindow = $true
    $null = $p.Start()
    $v = $p.StandardOutput.ReadToEnd().Trim()
    $p.WaitForExit()
    if ($p.ExitCode -eq 0 -and $v) { $v } else { '' }
}

function Get-VersionText { $v = Get-CurrentVersion; if ($v) { $v } else { '未知（旧版）' } }

# 程序退出后，文件可能还会被占用片刻。
function Copy-Program([string]$From, [string]$To = $target) {
    foreach ($i in 1..20) {
        try { Copy-Item -LiteralPath $From $To -Force; return } catch { $e = $_; Start-Sleep -Milliseconds 500 }
    }
    throw "无法替换 $To，请先停止手动运行的 wsguard。$e"
}

# 返回图形界面原来是否开着。关掉它不影响隧道。
function Stop-Gui {
    $p = @(Get-Process wsguard-gui -ErrorAction SilentlyContinue | Where-Object { $_.Path -eq $gui })
    if ($p) { $p | Stop-Process -Force; $p | Wait-Process -Timeout 10 }
    [bool]$p
}

function Install-Gui {
    $new = Join-Path $tmp 'wsguard-gui.exe'
    if (-not (Test-Path -LiteralPath $new)) { return }
    $open = Stop-Gui
    Copy-Program $new $gui
    $s = (New-Object -ComObject WScript.Shell).CreateShortcut($shortcut)
    $s.TargetPath = $gui
    $s.Save()
    if ($open) { Start-Process $gui }
    Write-Host '图形界面已安装，可从开始菜单打开 wsguard。'
}

# 把本脚本存在程序旁边，并记住配置目录。.cmd 只含 ASCII，避免代码页问题；
# 开头的 (goto) 让 cmd 先结束这个批处理，这样卸载时可以删除它。
function Save-Manager([string]$Script) {
    if ($Script) { Copy-Item -LiteralPath $Script $manager -Force }
    [IO.File]::WriteAllText((Join-Path $Dir 'wsguard-manage.cfg'), $ConfigDir, $utf8)
    [IO.File]::WriteAllText($launcher, "@(goto) 2>nul & powershell -NoProfile -ExecutionPolicy Bypass -File `"%~dp0wsguard-manage.ps1`" %*`r`n", $utf8)
}

# 只允许管理员和系统写入，否则普通程序能借服务取得系统权限。
function New-ProgramDirectory([string]$Path) {
    if (Test-Path -LiteralPath $Path) { return }
    $null = New-Item -ItemType Directory -Force $Path
    if (-not $admin) { return }
    $null = icacls.exe $Path /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-32-545:(OI)(CI)RX'
    if ($LASTEXITCODE) { throw "无法设置 $Path 的权限。" }
}

# 配置里有私钥：只允许系统、管理员和当前用户读取。
function New-PrivateDirectory([string]$Path) {
    if (Test-Path -LiteralPath $Path) { return }
    $null = New-Item -ItemType Directory -Force $Path
    $grant = '*S-1-5-18:(OI)(CI)F', '*S-1-5-32-544:(OI)(CI)F'
    if (-not $admin) { $grant += "*$([Security.Principal.WindowsIdentity]::GetCurrent().User.Value):(OI)(CI)F" }
    $null = icacls.exe $Path /inheritance:r /grant:r $grant
    if ($LASTEXITCODE) { throw "无法设置 $Path 的权限。" }
}

function Install-Program {
    Write-Host "系统：Windows $([Environment]::OSVersion.Version)，$arch"
    New-ProgramDirectory $Dir
    $probe = Join-Path $Dir '.wsguard-test'
    try { [IO.File]::WriteAllText($probe, ''); Remove-Item -LiteralPath $probe } catch { throw "不能写入 $Dir。请以管理员身份运行，或用 -Dir 换一个目录。" }

    $script:tmp = Join-Path ([IO.Path]::GetTempPath()) ('wsguard-' + [IO.Path]::GetRandomFileName().Substring(0, 8))
    $null = New-Item -ItemType Directory $tmp
    $script:tmp = (Get-Item -LiteralPath $tmp).FullName
    try {
        $source = Get-Source
        if ((Test-Installed) -and $source.Version -and $source.Version -eq (Get-CurrentVersion) -and -not $Force) {
            Write-Host "已是最新版本（$($source.Version)）。"
            if ($Yes -or -not (Confirm-Answer '仍要重新编译吗（例如 Go 本身有安全更新时）' 'n')) { return }
        }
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
        if (-not $source.Dir) { $source = Get-SourceFromProxy $go }
        $exe = Build-Wsguard $go $source

        $running = (Get-ServiceState) -eq 'Running'
        $backup = Join-Path $tmp 'old.exe'
        if (Test-Installed) { Copy-Item -LiteralPath $target $backup }
        if ($running) { Write-Step '重启服务'; Stop-Tunnel }
        try { Copy-Program $exe } catch { if ($running) { Start-Tunnel }; throw }
        if (-not (Test-Path -LiteralPath $dll)) {
            $sub = if ($arch -eq '386') { 'x86' } else { $arch }
            Copy-Item -LiteralPath (Join-Path $tmp "wt\wintun\bin\$sub\wintun.dll") $dll
        }
        if ($running) {
            try { Start-Tunnel } catch {
                Stop-Tunnel
                Copy-Program $backup
                Start-Tunnel
                throw '新版本无法启动，已恢复旧版本。原因见上面的日志。'
            }
        }
        Save-Manager (Join-Path $source.Dir 'install.ps1')
        Install-Gui
    } finally {
        foreach ($n in $oldEnv.Keys) { [Environment]::SetEnvironmentVariable($n, $oldEnv[$n]) }
        $oldEnv.Clear()
        Write-Step '删除源码和编译工具'
        Remove-Temp
    }
    Write-Host "已安装 $target（版本 $(Get-VersionText)）"
}

# ---- 配置 ----

function Get-Conf { @(Get-ChildItem -Path (Join-Path ([Management.Automation.WildcardPattern]::Escape($ConfigDir)) '*.conf') -File -ErrorAction SilentlyContinue) }

function Get-ConfigState {
    (Get-ChildItem -LiteralPath $ConfigDir -File -ErrorAction SilentlyContinue | Where-Object { $_.Extension -in '.conf', '.pem' } |
        ForEach-Object { $_.Name + (Get-FileHash -LiteralPath $_.FullName).Hash }) -join "`n"
}

function Edit-Config([switch]$New) {
    if (-not (Test-Installed)) { throw '还没有安装 wsguard。' }
    if (-not (Get-CurrentVersion)) { throw '已安装的是旧版程序，请先更新。' }
    if ($Yes) { throw '配置需要在终端中进行。' }
    New-PrivateDirectory $ConfigDir
    try { $null = Get-ChildItem -LiteralPath $ConfigDir } catch { throw "不能读取 $ConfigDir，请以管理员身份运行。" }
    $before = Get-ConfigState
    if ($New -or -not (Get-Conf)) { & $target init -dir $ConfigDir } else { & $target config -dir $ConfigDir }
    if ($LASTEXITCODE) { throw '配置没有完成。' }
    if ($before -ne (Get-ConfigState) -and $admin -and (Get-ServiceState) -and (Confirm-Answer '配置已改变，现在重启服务使它生效吗' 'y')) {
        Stop-Tunnel
        Start-Tunnel
    }
}

# ---- 系统服务 ----

function Get-ServiceState { $s = Get-Service $svc -ErrorAction SilentlyContinue; if ($s) { "$($s.Status)" } else { '' } }

function Get-ServiceCommand { (Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\$svc" -ErrorAction SilentlyContinue).ImagePath }

function Show-Log([int]$Lines) {
    if (Test-Path -LiteralPath $logFile) { Get-Content -LiteralPath $logFile -Tail $Lines -Encoding utf8 | ForEach-Object { Write-Host "  $_" } }
}

function Start-Tunnel {
    try {
        Start-Service $svc
        Start-Sleep 3 # 失败的服务会很快退出
        if ((Get-ServiceState) -ne 'Running') { throw '服务已退出。' }
    } catch {
        Show-Log 15
        throw "服务没有正常运行。$_"
    }
    Show-Log 8
    Write-Host '服务正在运行。'
}

function Stop-Tunnel { Stop-Service $svc -Force }

function Assert-Service {
    if (-not $admin) { throw '控制系统服务需要管理员身份。' }
    if (-not (Get-ServiceState)) { throw '还没有注册系统服务。' }
}

# 服务以系统权限运行，所以它的程序不能让普通用户改写。
function Assert-AdminOnly([string]$Path) {
    $trusted = 'S-1-5-18', 'S-1-5-32-544', 'S-1-3-0', 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464'
    # 写入、追加、删除、改权限、取得所有权，以及通用的写和完全控制。
    $write = 0x2 -bor 0x4 -bor 0x40 -bor 0x10000 -bor 0x40000 -bor 0x80000 -bor 0x10000000 -bor 0x40000000
    foreach ($r in (Get-Acl -LiteralPath $Path).GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) {
        if ($r.AccessControlType -eq 'Allow' -and $r.IdentityReference.Value -notin $trusted -and ([int64]$r.FileSystemRights -band $write)) {
            throw "普通用户可以改写 $Path，用它注册系统服务不安全。请以管理员身份重新安装到 $(Join-Path $env:ProgramFiles 'wsguard')。"
        }
    }
}

function Register-Tunnel {
    if (-not $admin) { throw '注册系统服务需要管理员身份。' }
    if (-not (Test-Installed)) { throw '还没有安装 wsguard。' }
    if (-not (Get-CurrentVersion)) { throw '已安装的是旧版程序，请先更新。' }
    $confs = Get-Conf
    if (-not $confs) { throw "$ConfigDir 中没有配置，请先生成配置。" }
    foreach ($p in $Dir, $target, (Join-Path $Dir 'wintun.dll')) { Assert-AdminOnly $p }

    $old = Get-ServiceCommand
    if ($old -and $old -notlike "*wsguard.exe*") { throw "已有另一个名为 $svc 的服务，请先处理它。" }
    $default = if ($old -match '"([^"]+\.conf)"$') { $Matches[1] } else {
        @('client.conf', 'server.conf' | ForEach-Object { Join-Path $ConfigDir $_ } | Where-Object { Test-Path -LiteralPath $_ }) + $confs[0].FullName | Select-Object -First 1
    }
    $confs | ForEach-Object { Write-Host "  $($_.FullName)" }
    $conf = Read-Answer '服务使用哪一个配置' $default
    if (-not [IO.Path]::IsPathRooted($conf)) { $conf = Join-Path $ConfigDir $conf }
    if (-not (Test-Path -LiteralPath $conf -PathType Leaf)) { throw "没有这个文件：$conf" }

    Write-Step '注册系统服务'
    $cmd = "`"$target`" up -log `"$logFile`" `"$conf`""
    if ($old) {
        Stop-Tunnel
        $r = Get-CimInstance Win32_Service -Filter "Name='$svc'" | Invoke-CimMethod -MethodName Change -Arguments @{ PathName = $cmd }
        if ($r.ReturnValue) { throw "无法修改系统服务（错误 $($r.ReturnValue)）。" }
    } else {
        $null = New-Service -Name $svc -BinaryPathName $cmd -DisplayName 'wsguard' -Description 'wsguard tunnel' -StartupType Automatic -DependsOn Tcpip
    }
    # 意外退出后 5 秒重启；程序报告失败也算意外退出。
    $null = sc.exe failure $svc reset= 86400 actions= restart/5000/restart/5000/restart/5000
    $null = sc.exe failureflag $svc 1
    Start-Tunnel
    Write-Host '已设为开机启动。'
}

function Unregister-Tunnel {
    Write-Step '停止并删除系统服务'
    Stop-Tunnel
    $null = sc.exe delete $svc
    if ($LASTEXITCODE) { throw '无法删除系统服务。' }
}

# ---- 其他命令 ----

function Show-Status {
    if (-not (Test-Installed)) { throw '还没有安装 wsguard。' }
    Write-Host "程序：$target（版本 $(Get-VersionText)）"
    Write-Host "配置：$ConfigDir"
    $s = Get-ServiceState
    if (-not $s) { Write-Host '服务：未注册'; return }
    Write-Host "服务：$s（$(Get-ServiceCommand)）"
    Write-Host '最近的日志：'
    Show-Log 20
}

# 返回是否已卸载。
function Uninstall-Program {
    if (-not (Test-Installed) -and -not (Get-ServiceState)) { throw '还没有安装 wsguard。' }
    if ((Get-ServiceState) -and -not $admin) { throw '卸载系统服务需要管理员身份。' }
    if (-not $Yes -and -not (Confirm-Answer '确定卸载 wsguard 吗' 'n')) { Write-Host '已取消。'; return $false }
    # 只处理像是 wsguard 自己的文件，配置目录可能是用户指定的公共目录。
    $files = @(Get-Conf | Where-Object { Select-String -LiteralPath $_.FullName -Pattern '^\[Interface\]' -Quiet }) +
        @('cert.pem', 'key.pem' | ForEach-Object { Get-Item -LiteralPath (Join-Path $ConfigDir $_) -ErrorAction SilentlyContinue })
    $delete = [bool]$Purge
    if ($files -and -not $delete -and -not $Yes) {
        Write-Host '配置和密钥：'
        $files | ForEach-Object { Write-Host "  $($_.FullName)" }
        $delete = Confirm-Answer '也永久删除这些文件吗？密钥无法恢复' 'n'
    }

    if (Get-ServiceState) { Unregister-Tunnel }
    if (Test-Path -LiteralPath $gui) {
        $null = Stop-Gui
        if (Test-Path -LiteralPath $shortcut) { Remove-Item -LiteralPath $shortcut }
    }
    foreach ($n in 'wsguard-gui.exe', 'wsguard.exe', 'wintun.dll', 'wsguard.log', 'wsguard.log.1', 'wsguard-manage.cfg', 'wsguard-manage.ps1', 'wsguard-manage.cmd') {
        $f = Join-Path $Dir $n
        foreach ($i in 1..20) {
            if (-not (Test-Path -LiteralPath $f)) { break }
            try { Remove-Item -LiteralPath $f -Force } catch {
                if ($i -eq 20) { throw "无法删除 $f，请先停止手动运行的 wsguard。" }
                Start-Sleep -Milliseconds 500
            }
        }
    }
    if ($delete) { $files | ForEach-Object { Remove-Item -LiteralPath $_.FullName -Force } }
    foreach ($d in $(if ($delete) { $Dir, $ConfigDir } else { $Dir })) {
        if (-not (Test-Path -LiteralPath $d)) { continue }
        if (Get-ChildItem -LiteralPath $d -Force) { Write-Host "$d 中还有其他文件，没有删除。" } else { Remove-Item -LiteralPath $d }
    }
    if ($files -and -not $delete) { Write-Host "配置保留在 $ConfigDir" }
    Write-Host '已卸载。wintun 驱动可能还被 WireGuard 等程序使用，所以没有删除。'
    $true
}

function Install-All {
    if (-not (Test-Installed)) { Set-Locations (Read-Answer '程序安装到' $Dir) $ConfigDir }
    Install-Program
    if ($NoConfig) { return }
    if (-not $Yes -and -not (Get-Conf)) {
        Write-Step '配置'
        Set-Locations $Dir (Read-Answer '配置保存到' $ConfigDir)
        Save-Manager
        Edit-Config
    }
    if (-not $Yes -and $admin -and -not (Get-ServiceState) -and (Get-Conf) -and (Confirm-Answer '注册为系统服务并开机启动吗' 'y')) { Register-Tunnel }
    Write-Host "`n以后运行 $launcher 可更新、修改配置、控制服务或卸载。"
    if (-not $admin) { Write-Host '注册系统服务和启动隧道都需要管理员身份。' }
}

function Show-Menu {
    while ($true) {
        $s = Get-ServiceState
        Write-Host @"

wsguard 管理    版本：$(Get-VersionText)    服务：$(if ($s) { $s } else { '未注册' })$(if (-not $admin) { '    （非管理员，不能控制服务）' })
  1) 更新程序
  2) 修改配置
  3) 重新生成配置
  4) 注册系统服务，或更换它使用的配置
  5) 启动服务
  6) 停止服务
  7) 重启服务
  8) 状态和日志
  9) 卸载
  0) 退出
"@
        try {
            switch (Read-Answer '选择' '0') {
                '1' { Install-Program }
                '2' { Edit-Config }
                '3' { Edit-Config -New }
                '4' { Register-Tunnel }
                '5' { Assert-Service; Start-Tunnel }
                '6' { Assert-Service; Stop-Tunnel }
                '7' { Assert-Service; Stop-Tunnel; Start-Tunnel }
                '8' { Show-Status }
                '9' { if (Uninstall-Program) { return } }
                '0' { return }
                default { Write-Host '请输入 0 到 9。' }
            }
        } catch { Write-Host "`n错误：$_" -ForegroundColor Red }
    }
}

function Set-Locations([string]$Program, [string]$Config) {
    $script:Dir = Resolve-FullPath $Program
    $script:ConfigDir = Resolve-FullPath $Config
    $script:target = Join-Path $Dir 'wsguard.exe'
    $script:manager = Join-Path $Dir 'wsguard-manage.ps1'
    $script:launcher = Join-Path $Dir 'wsguard-manage.cmd'
    $script:logFile = Join-Path $Dir 'wsguard.log'
    $script:gui = Join-Path $Dir 'wsguard-gui.exe'
    $script:shortcut = Join-Path ([Environment]::GetFolderPath('CommonPrograms')) 'wsguard.lnk'
}

if ([Environment]::OSVersion.Platform -ne 'Win32NT') { throw '这个脚本用于 Windows，Linux 请用 install.sh。' }
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
# 从注册表读取真实的处理器类型；环境变量在模拟运行的 PowerShell 里不准。
$cpu = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Environment').PROCESSOR_ARCHITECTURE
$arch = @{ AMD64 = 'amd64'; ARM64 = 'arm64'; x86 = '386' }[$cpu]
if (-not $arch) { throw "不支持的处理器：$cpu" }

$admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
$system = (Join-Path $env:ProgramFiles 'wsguard'), (Join-Path $env:ProgramData 'wsguard')
$own = (Join-Path $env:LOCALAPPDATA 'Programs\wsguard'), (Join-Path $env:LOCALAPPDATA 'wsguard')
if (-not $Dir) {
    # 从安装目录运行时就用那里；否则找已有的安装，都没有时用默认目录。
    $Dir = if ($PSScriptRoot -and (Split-Path $PSCommandPath -Leaf) -eq 'wsguard-manage.ps1') { $PSScriptRoot }
    elseif ($admin -or (Test-Path -LiteralPath (Join-Path $system[0] 'wsguard.exe'))) { $system[0] }
    else { $own[0] }
}
if (-not $ConfigDir) {
    $saved = Join-Path (Resolve-FullPath $Dir) 'wsguard-manage.cfg'
    $ConfigDir = if (Test-Path -LiteralPath $saved) { [IO.File]::ReadAllText($saved).Trim() }
    elseif ($admin -or (Resolve-FullPath $Dir) -eq $system[0]) { $system[1] }
    else { $own[1] }
}
Set-Locations $Dir $ConfigDir

try {
    if (-not $Command -and -not $Yes -and (Test-Installed)) { Show-Menu; return }
    switch ($Command) {
        'update' { if (Test-Installed) { Install-Program } else { throw '还没有安装 wsguard。' } }
        'config' { Edit-Config }
        'service' { Register-Tunnel }
        'start' { Assert-Service; Start-Tunnel }
        'stop' { Assert-Service; Stop-Tunnel }
        'restart' { Assert-Service; Stop-Tunnel; Start-Tunnel }
        'status' { Show-Status }
        'uninstall' { $null = Uninstall-Program }
        default { Install-All }
    }
} catch {
    Write-Host "`n错误：$_" -ForegroundColor Red
    exit 1
}
