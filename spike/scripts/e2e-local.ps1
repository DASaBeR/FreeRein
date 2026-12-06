# Local loopback end-to-end check for the connectivity spike.
# Usage (from spike/):  dotnet build; .\scripts\e2e-local.ps1
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
$work = Join-Path ([IO.Path]::GetTempPath()) "freerein-spike-e2e"
Remove-Item -Recurse -Force $work -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Force $work | Out-Null

$relayDll = "$root\relay\bin\Debug\net10.0\freerein-relay.dll"
$pcDll    = "$root\pc-listener\bin\Debug\net10.0\freerein-pc-listener.dll"
$probeDll = "$root\probe\bin\Debug\net10.0\probe.dll"
$results = @()

function Start-Bg($name, $argList, $envs) {
    foreach ($k in $envs.Keys) { Set-Item "env:$k" $envs[$k] }
    $p = Start-Process dotnet -ArgumentList $argList -PassThru -NoNewWindow `
        -RedirectStandardOutput "$work\$name.out.log" -RedirectStandardError "$work\$name.err.log"
    foreach ($k in $envs.Keys) { Remove-Item "env:$k" }
    return $p
}
function Probe($label, $expectPass, $probeArgs) {
    Write-Host "=== $label ==="
    & dotnet $probeDll @probeArgs | Write-Host
    $ok = ($LASTEXITCODE -eq 0) -eq $expectPass
    $script:results += [pscustomobject]@{ Check = $label; Result = $(if ($ok) { 'PASS' } else { 'FAIL' }) }
}

$gen = & dotnet $relayDll gen-cert --ip 127.0.0.1 --out "$work\relay.pfx"
$spki = ($gen | Select-String 'SPKI pin : (.+)$').Matches[0].Groups[1].Value

$relayEnv = @{ RELAY_DATADIR = $work; RELAY_HTTP_PORT = '18080'; RELAY_HTTPS_PORT = '18443' }
$relay = Start-Bg 'relay' @($relayDll) $relayEnv
Start-Sleep 3
$pc = Start-Bg 'pc' @($pcDll, '--bind', 'loopback', '--port', '47399', '--no-mdns', '--relay', 'ws://127.0.0.1:18080', '--room', 'e2e') @{}
Start-Sleep 3

try {
    Probe 'direct IPv4' $true @('ws://127.0.0.1:47399/ws', '--count', '50')
    Probe 'direct IPv6' $true @('ws://[::1]:47399/ws', '--count', '20')
    Probe 'relay ws' $true @('ws://127.0.0.1:18080', '--relay', '--room', 'e2e', '--count', '50')
    Probe 'relay wss pinned' $true @('wss://127.0.0.1:18443', '--relay', '--room', 'e2e', '--pin', $spki)
    Probe 'relay wss wrong pin rejected' $false @('wss://127.0.0.1:18443', '--relay', '--room', 'e2e', '--pin', 'sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=')
    Probe 'relay wss unpinned self-signed rejected' $false @('wss://127.0.0.1:18443', '--relay', '--room', 'e2e')

    Stop-Process -Id $relay.Id -Force
    Start-Sleep 2
    $relay = Start-Bg 'relay2' @($relayDll) $relayEnv
    Start-Sleep 6
    Probe 'PC reconnects after relay restart' $true @('ws://127.0.0.1:18080', '--relay', '--room', 'e2e', '--count', '10')
}
finally {
    Stop-Process -Id $pc.Id -Force -ErrorAction SilentlyContinue
    Stop-Process -Id $relay.Id -Force -ErrorAction SilentlyContinue
}

$results | Format-Table -AutoSize
Write-Host "Logs: $work"
if ($results.Result -contains 'FAIL') { exit 1 }
