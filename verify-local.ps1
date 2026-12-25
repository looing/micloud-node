[CmdletBinding()]
param(
    [ValidateSet('All','Continuity','WeakLink','Load','Reload','PanelRecovery','ReportRecovery','Churn','Accounting','Rate','Protocols','VMessWS','FinalReport','UDP','Relay','ConcurrentSync','Soak','Regression','Bench','BuildLinux','BuildWindows')]
    [string]$Stage = 'All',
    [ValidateRange(1,100)][int]$Count = 1,
    [ValidateRange(1,720)][int]$Minutes = 120,
    [ValidateSet('Both','xray','sing-box')][string]$Kernel = 'Both',
    [string]$ToolRoot = 'E:\software\WinLibs-16.2.0'
)
$ErrorActionPreference = 'Stop'
$previous = @{}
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
    & python tools/prepare.py
    if ($LASTEXITCODE -ne 0) { throw 'Kernel preparation failed' }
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
    # Current sing-tun includes the network callback synchronization fix.
    $prefix = Join-Path $env:TEMP ("micloud-" + [guid]::NewGuid())
    if ($Stage -eq 'BuildWindows') {
        $env:CGO_ENABLED = '0'
        Invoke-NodeCheck build -mod=readonly -o "$prefix.exe" ./cmd/micloud-node
        Write-Host "Built $prefix.exe"
        return
    }
    if ($Stage -in 'All','Regression') {
        Invoke-NodeCheck test -count=1 ./...
        Invoke-NodeCheck test -race -count=1 ./internal/...
    }
    if ($Stage -eq 'Bench') {
        Invoke-NodeCheck test -run '^$' -bench '^Benchmark(Process|UpdateBuckets|UserHash)$' -benchtime=300ms "-count=$Count" ./internal/tracker ./internal/limiter ./internal/service
    } elseif ($Stage -ne 'Regression') {
        $pattern = if ($Stage -eq 'All') { '^TestLocal(Continuity|WeakLink|Load|Reload|PanelRecovery|ReportRecovery|Churn|Accounting|Protocols|VMessWS|FinalReport|UDP|Relay|ConcurrentSync|Rate)$' } else { '^TestLocal' + $Stage + '$' }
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
        $output = & go test -tags 'integration with_quic with_utls' -race -v "-count=$Count" "-timeout=${timeout}s" -run $pattern ./internal/service @extra |
            ForEach-Object {
                if ($_ -match 'WARNING: DATA RACE|^panic|^fatal error') { $trace = $true }
                if ($trace -or $_ -match '^--- |^\s+--- |^ok\s|_test.go:\d+:|^PASS$|^FAIL|^panic|WARNING: DATA RACE|^# |\.go:\d+:') { Write-Host $_; $_ }
            }
        if ($LASTEXITCODE -ne 0) { throw "Integration tests failed (exit $LASTEXITCODE)" }
        $expected = if ($Stage -eq 'All') { 15 } else { 1 }
        if (@($output -match '^--- PASS: TestLocal').Count -ne ($expected * $Count)) { throw 'Missing test results' }
        if ($Stage -eq 'Soak' -and @($output -match 'verified frames, .*temporary users').Count -ne ($instances * $Count)) { throw 'Missing soak results' }
    }
} finally {
    Pop-Location
    foreach ($key in $previous.Keys) {
        [Environment]::SetEnvironmentVariable($key,$previous[$key],'Process')
    }
}
