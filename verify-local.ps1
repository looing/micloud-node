[CmdletBinding()]
param(
    [ValidateSet('All','Continuity','WeakLink','Load','Reload','PanelRecovery','ReportRecovery','Churn','Accounting','Protocols','FinalReport','UDP','Relay','ConcurrentSync','Soak','Regression','Bench','BuildLinux','BuildWindows')]
    [string]$Stage = 'All',
    [ValidateRange(1,100)][int]$Count = 1,
    [ValidateRange(1,720)][int]$Minutes = 120,
    [ValidateSet('Both','xray','sing-box')][string]$Kernel = 'Both',
    [string]$ToolRoot = 'E:\software\WinLibs-16.2.0'
)
$ErrorActionPreference = 'Stop'
$previous = @{}
$patchFiles = @()
$patchDir = $null
foreach ($key in 'Path','TEMP','TMP','GOCACHE','CGO_ENABLED','GOPROXY','GOOS','GOARCH','GORACE','GOFLAGS') {
    $previous[$key] = [Environment]::GetEnvironmentVariable($key,'Process')
}
function Invoke-NodeCheck {
    Write-Host "go $args"
    $lines = & go @args
    if ($LASTEXITCODE -ne 0) { $lines | Select-Object -Last 100 | Out-Host }
    $lines
    if ($LASTEXITCODE -ne 0) { throw "Test failed (exit $LASTEXITCODE)" }
}
Push-Location $PSScriptRoot
try {
    $bin = Join-Path $ToolRoot 'mingw64\bin'
    if (!(Test-Path -LiteralPath (Join-Path $bin 'gcc.exe'))) { throw "Missing GCC under $bin" }
    $env:Path = "$bin;$env:Path"
    $env:TEMP = $env:TMP = Join-Path $ToolRoot 'tmp'
    $env:GOCACHE = Join-Path $ToolRoot 'go-cache'
    New-Item -ItemType Directory -Force -Path $env:TEMP,$env:GOCACHE | Out-Null
    $env:GORACE = 'halt_on_error=1'
    $env:CGO_ENABLED = '1'
    $env:GOPROXY = 'off'
    if ($Stage -eq 'BuildLinux') {
        $env:CGO_ENABLED = '0'
        $env:GOOS = 'linux'
        $tags = 'with_quic with_utls with_wireguard with_gvisor with_acme with_clash_api'
        foreach ($arch in 'amd64','arm64') {
            $env:GOARCH = $arch
            $file = Join-Path $env:TEMP ("node-check-" + [guid]::NewGuid() + ".elf")
            try {
                Invoke-NodeCheck build -p 4 -mod=readonly -ldflags '-s -w' -tags $tags -o $file ./cmd/micloud-node
                $stream = [IO.File]::OpenRead($file)
                try {
                    $header = New-Object byte[] 20
                    $read = $stream.Read($header,0,20)
                    $machine = if ($arch -eq 'amd64') {62} else {183}
                    if ($read -ne 20 -or [BitConverter]::ToUInt32($header,0) -ne 0x464c457f -or [BitConverter]::ToUInt16($header,18) -ne $machine) {
                        throw "Unexpected ELF header for $arch"
                    }
                    Write-Host "PASS linux/$arch ($($stream.Length) bytes)"
                } finally { $stream.Dispose() }
            } finally {
                if (Test-Path -LiteralPath $file -PathType Leaf) { Remove-Item -LiteralPath $file }
            }
        }
        return
    }
    # Backport timer synchronization for concurrent Windows network callbacks.
    # Keep the Go module cache untouched. Fail closed when the pinned source changes.
    $module = & go list -mod=readonly -m -f '{{.Dir}}' github.com/sagernet/sing-tun
    if ($LASTEXITCODE -ne 0 -or !$module) { throw 'Missing sing-tun module' }
    $source = Join-Path $module 'monitor_shared.go'
    if ((Get-FileHash -LiteralPath $source).Hash -ne '9151EB636EC9ECC15C58F4D729FC0876EA7FA5D663D8C0E3E54877B823E576CA') {
        throw 'Review Windows monitor fix for new sing-tun version'
    }
    $prefix = Join-Path $env:TEMP ("network-monitor-" + [guid]::NewGuid())
    $patchFiles = @("$prefix.mod","$prefix.sum")
    $patchDir = "$prefix-src"
    Copy-Item -LiteralPath $module -Destination $patchDir -Recurse
    Copy-Item go.mod "$prefix.mod"
    Copy-Item go.sum "$prefix.sum"
    $code = [IO.File]::ReadAllText($source)
    $code = $code.Replace('delayCheckUpdate() {', "delayCheckUpdate() {`n`tm.access.Lock()`n`tdefer m.access.Unlock()")
    $code = $code.Replace('type defaultInterfaceMonitor struct {', "type defaultInterfaceMonitor struct {`n`tcheckMu sync.Mutex")
    $code = $code.Replace('postCheckUpdate() {', "postCheckUpdate() {`n`tm.checkMu.Lock()`n`tdefer m.checkMu.Unlock()")
    $target = Join-Path $patchDir 'monitor_shared.go'
    (Get-Item -LiteralPath $target).IsReadOnly = $false
    [IO.File]::WriteAllText($target,$code)
    & go mod edit "-modfile=$prefix.mod" "-replace=github.com/sagernet/sing-tun=$patchDir"
    if ($LASTEXITCODE -ne 0) { throw 'Cannot prepare Windows monitor fix' }
    $env:GOFLAGS = "$env:GOFLAGS `"-modfile=$prefix.mod`""
    if ((& go list -m -f '{{.Dir}}' github.com/sagernet/sing-tun) -ne $patchDir) { throw 'Missing monitor fix' }
    Write-Host 'Using Windows sing-tun monitor synchronization patch'
    if ($Stage -eq 'BuildWindows') {
        $env:CGO_ENABLED = '0'
        Invoke-NodeCheck build -mod=readonly -o "$prefix.exe" ./cmd/micloud-node
        Write-Host "Built $prefix.exe"
        return
    }
    if ($Stage -in 'All','Regression') {
        Copy-Item internal/kernel/singbox/testdata/monitor_windows_test.go (Join-Path $patchDir 'node_monitor_windows_test.go')
        Invoke-NodeCheck test -race -count=5 -run '^TestSimultaneousNetworkNotifications$' github.com/sagernet/sing-tun
        Invoke-NodeCheck test -count=1 ./...
        Invoke-NodeCheck test -race -count=1 ./internal/...
    }
    if ($Stage -eq 'Bench') {
        Invoke-NodeCheck test -run '^$' -bench '^Benchmark(Process|UpdateBuckets|UserHash)$' -benchtime=300ms "-count=$Count" ./internal/tracker ./internal/limiter ./internal/service
    } elseif ($Stage -ne 'Regression') {
        $pattern = if ($Stage -eq 'All') { '^TestLocal(Continuity|WeakLink|Load|Reload|PanelRecovery|ReportRecovery|Churn|Accounting|Protocols|FinalReport|UDP|Relay|ConcurrentSync)$' } else { '^TestLocal' + $Stage + '$' }
        $timeout = 150 * $Count
        $extra = @()
        if ($Stage -eq 'Soak') {
            $instances = 2
            if ($Kernel -ne 'Both') {
                $pattern += '/^' + $Kernel + '$'
                $instances = 1
            }
            $timeout = (120 + $Minutes * 60 * $instances) * $Count
            $extra = @('-args', "-soak-duration=${Minutes}m")
        } elseif ($Kernel -ne 'Both') {
            throw '-Kernel only applies to Soak'
        }
        Write-Host "Running $pattern $extra"
        $trace = $false
        $output = & go test -tags integration -race -v "-count=$Count" "-timeout=${timeout}s" -run $pattern ./internal/service @extra |
            ForEach-Object {
                if ($_ -match 'WARNING: DATA RACE|^panic|^fatal error') { $trace = $true }
                if ($trace -or $_ -match '^--- |^\s+--- |^ok\s|_test.go:\d+:|^PASS$|^FAIL|^panic|WARNING: DATA RACE|^# |\.go:\d+:') { Write-Host $_; $_ }
            }
        if ($LASTEXITCODE -ne 0) { throw "Integration tests failed (exit $LASTEXITCODE)" }
        $expected = if ($Stage -eq 'All') { 13 } else { 1 }
        if (@($output -match '^--- PASS: TestLocal').Count -ne ($expected * $Count)) { throw 'Missing test results' }
        if ($Stage -eq 'Soak' -and @($output -match 'verified frames, .*temporary users').Count -ne ($instances * $Count)) { throw 'Missing soak results' }
    }
} finally {
    Pop-Location
    foreach ($key in $previous.Keys) {
        [Environment]::SetEnvironmentVariable($key,$previous[$key],'Process')
    }
    foreach ($file in $patchFiles) {
        if (Test-Path -LiteralPath $file -PathType Leaf) { Remove-Item -LiteralPath $file }
    }
    if ($patchDir -and (Test-Path -LiteralPath $patchDir -PathType Container)) {
        $resolved = (Resolve-Path -LiteralPath $patchDir).Path
        if ((Split-Path $resolved) -ne (Resolve-Path (Join-Path $ToolRoot 'tmp')).Path -or
            (Split-Path $resolved -Leaf) -notmatch '^network-monitor-[a-f0-9-]{36}-src$') { throw 'Unexpected cleanup path' }
        Remove-Item -LiteralPath $resolved -Force -Recurse
    }
}
