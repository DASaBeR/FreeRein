# PC-side end-to-end check against the REAL spike Relay (Mode C, all three variants).
# The PC listener (relay-only, --no-lan) and the probe (stand-in for the phone) both connect
# outbound to the relay, so this proves the relay path from this PC's network.
#
# Usage (from spike/):
#   dotnet build
#   .\scripts\e2e-relay.ps1 -Domain relay.example.com -Ip 203.0.113.10 -Pin sha256/... -Room <random>
#   .\scripts\e2e-relay.ps1 ... -Variant 2          # one variant only
#   .\scripts\e2e-relay.ps1 ... -KeepPc 1           # leave the PC connected on variant 1 (for restart/phone tests)
#
# The relay is one process, so all variants share one room namespace: each variant uses its own room
# (<Room>-v1/-v2/-v3) and its own PC listener, so a result covers exactly one path.
param(
    [Parameter(Mandatory)] [string] $Domain,
    [Parameter(Mandatory)] [string] $Ip,
    [Parameter(Mandatory)] [string] $Pin,
    [Parameter(Mandatory)] [string] $Room,
    [int] $PlainPort = 8080,
    [int] $TlsPort = 8443,
    [int] $Count = 50,
    [ValidateSet('all', '1', '2', '3')] [string] $Variant = 'all',
    [ValidateSet('', '1', '2', '3')] [string] $KeepPc = ''
)
$ErrorActionPreference = 'Continue'   # Windows PowerShell 5.1: native stderr must not abort the run
$root = Split-Path $PSScriptRoot -Parent
$work = Join-Path ([IO.Path]::GetTempPath()) "freerein-spike-e2e-relay"
Remove-Item -Recurse -Force $work -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Force $work | Out-Null

$pcDll    = "$root\pc-listener\bin\Debug\net10.0\freerein-pc-listener.dll"
$probeDll = "$root\probe\bin\Debug\net10.0\probe.dll"
foreach ($f in $pcDll, $probeDll) { if (-not (Test-Path $f)) { Write-Error "missing $f - run 'dotnet build' in spike/ first"; exit 2 } }

$ipHost = if ($Ip.Contains(':')) { "[$Ip]" } else { $Ip }
$variants = @{
    '1' = @{ Name = 'v1 domain + Lets Encrypt'; Url = "wss://$Domain";            Pin = $null }
    '2' = @{ Name = 'v2 IP + pinned self-signed'; Url = "wss://${ipHost}:$TlsPort"; Pin = $Pin }
    '3' = @{ Name = 'v3 IP plain ws';            Url = "ws://${ipHost}:$PlainPort"; Pin = $null }
}
$results = @()
function Add-Result($check, $ok, $note = '') {
    $script:results += [pscustomobject]@{ Check = $check; Result = $(if ($ok) { 'PASS' } else { 'FAIL' }); Note = $note }
}

# --- Context: which path does this PC use? (read-only) ---
Write-Host "=== Context ==="
# Ask Windows which route it would pick for the server IP (a full-tunnel VPN often adds 0/1 + 128/1
# routes instead of replacing 0.0.0.0/0, so the default route alone is misleading).
$route = Find-NetRoute -RemoteIPAddress $Ip -ErrorAction SilentlyContinue | Where-Object { $_.DestinationPrefix } | Select-Object -First 1
$src = Find-NetRoute -RemoteIPAddress $Ip -ErrorAction SilentlyContinue | Where-Object { $_.IPAddress } | Select-Object -First 1
if ($route) {
    $path = "$($route.InterfaceAlias), route $($route.DestinationPrefix), source $($src.IPAddress)"
    Write-Host "  path to ${Ip}: $path"
    Add-Result "path to $Ip" $true $path
}
try {
    $dns = Resolve-DnsName $Domain -ErrorAction Stop | Where-Object { $_.IPAddress } | ForEach-Object IPAddress
    Write-Host "  $Domain -> $($dns -join ', ')"
    Add-Result "DNS $Domain" $true ($dns -join ', ')
} catch { Add-Result "DNS $Domain" $false $_.Exception.Message }

# --- Health endpoints (curl.exe: PowerShell 5.1 cannot skip cert checks per request) ---
Write-Host "=== healthz ==="
$health = @(
    @{ Label = 'healthz v1'; Url = "https://$Domain/healthz";          K = $false }
    @{ Label = 'healthz v2'; Url = "https://${ipHost}:$TlsPort/healthz";  K = $true }   # pinned below by the probe, not here
    @{ Label = 'healthz v3'; Url = "http://${ipHost}:$PlainPort/healthz"; K = $false }
)
foreach ($h in $health) {
    $curlArgs = @('-s', '--max-time', '15', '-w', '\n%{http_code} %{time_total}s')
    if ($h.K) { $curlArgs += '-k' }
    $out = (& curl.exe @curlArgs $h.Url 2>&1) -join ' '
    Write-Host "  $($h.Label): $out"
    Add-Result $h.Label ($out -match '"ok":true') $out
}

function Start-Pc($v, $roomId) {
    $a = @($pcDll, '--no-lan', '--no-mdns', '--relay', $v.Url, '--room', $roomId)
    if ($v.Pin) { $a += @('--pin', $v.Pin) }
    $tag = "pc-$roomId"
    $p = Start-Process dotnet -ArgumentList $a -PassThru -NoNewWindow `
        -RedirectStandardOutput "$work\$tag.out.log" -RedirectStandardError "$work\$tag.err.log"
    return $p
}
function Invoke-Probe($label, $expectPass, $probeArgs) {
    Write-Host "=== $label ==="
    $out = & dotnet $probeDll @probeArgs 2>&1 | ForEach-Object { "$_" }
    $out | Write-Host
    $ok = ($LASTEXITCODE -eq 0) -eq $expectPass
    $note = ($out | Where-Object { $_ -match 'open in|rtt|RTT|256|KiB|connect:' }) -join ' | '
    Add-Result $label $ok $note
}

$selected = if ($Variant -eq 'all') { '1', '2', '3' } else { , $Variant }
foreach ($id in $selected) {
    $v = $variants[$id]
    $roomId = "$Room-v$id"
    $pc = Start-Pc $v $roomId
    Start-Sleep 5
    try {
        $pa = @($v.Url, '--relay', '--room', $roomId, '--count', "$Count")
        if ($v.Pin) { $pa += @('--pin', $v.Pin) }
        Invoke-Probe "$($v.Name): PC + probe" $true $pa

        if ($id -eq '2') {
            Invoke-Probe 'v2 wrong pin rejected' $false @($v.Url, '--relay', '--room', $roomId, '--count', '1',
                '--pin', 'sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=')
            Invoke-Probe 'v2 unpinned self-signed rejected' $false @($v.Url, '--relay', '--room', $roomId, '--count', '1')
        }
    }
    finally {
        if ($KeepPc -eq $id) {
            Write-Host "PC listener left running on $($v.Url) room '$roomId' (PID $($pc.Id)). Stop with: Stop-Process -Id $($pc.Id)"
        } else {
            Stop-Process -Id $pc.Id -Force -ErrorAction SilentlyContinue
        }
    }
}

$results | Format-Table -AutoSize -Wrap
Write-Host "Logs: $work"
if ($results.Result -contains 'FAIL') { exit 1 }
