# Builds the spike app as a standalone release APK (JS bundled, no Metro needed) and optionally installs it.
# Sets JAVA_HOME / ANDROID_HOME for this process only; global environment is not changed.
#   .\build-android.ps1                            build
#   .\build-android.ps1 -Install                   build + install to the USB-connected phone
#   .\build-android.ps1 -InstallOnly               install the last built APK without rebuilding
#   .\build-android.ps1 -Abi "arm64-v8a,x86_64"    also build for the emulator
# adb uses port 5038: on this PC Windows reserves TCP 4938-5037 (Hyper-V/WinNAT), which blocks adb's default 5037.
param(
    [switch]$Install,
    [switch]$InstallOnly,
    [string]$Abi = "arm64-v8a",
    [int]$AdbPort = 5038,
    [string]$Jdk = "C:\Program Files\Java\jdk-17",
    [string]$Sdk = "D:\Programming\Android\Sdk"
)
$ErrorActionPreference = 'Stop'
$env:JAVA_HOME = $Jdk
$env:ANDROID_HOME = $Sdk
$env:ANDROID_ADB_SERVER_PORT = "$AdbPort"
$env:Path = "$Jdk\bin;$Sdk\platform-tools;$env:Path"
$android = Join-Path $PSScriptRoot 'android'
$adb = Join-Path $Sdk 'platform-tools\adb.exe'

Set-Content -Encoding ascii (Join-Path $android 'local.properties') ("sdk.dir=" + ($Sdk -replace '\\', '\\'))

# Windows PowerShell 5.1 turns native stderr lines into errors; don't let that abort native tools.
$ErrorActionPreference = 'Continue'

if (-not $InstallOnly) {
    & "$android\gradlew.bat" -p $android assembleRelease "-PreactNativeArchitectures=$Abi" --console=plain 2>&1 |
        ForEach-Object { "$_" }
    if ($LASTEXITCODE -ne 0) { throw "gradle failed ($LASTEXITCODE)" }
}

$apk = Join-Path $android 'app\build\outputs\apk\release\app-release.apk'
if (-not (Test-Path $apk)) { throw "APK not found: $apk (build first)" }
Write-Host ("APK: {0} ({1:N1} MB)" -f $apk, ((Get-Item $apk).Length / 1MB))

if ($Install -or $InstallOnly) {
    & $adb -P $AdbPort start-server 2>&1 | ForEach-Object { "$_" }
    $devices = & $adb -P $AdbPort devices 2>&1 | ForEach-Object { "$_" } | Select-String "`tdevice$"
    if (-not $devices) {
        throw "No authorized device. Connect the phone by USB, enable USB debugging, accept the prompt, then run: .\build-android.ps1 -InstallOnly"
    }
    & $adb -P $AdbPort install -r $apk 2>&1 | ForEach-Object { "$_" }
    if ($LASTEXITCODE -ne 0) { throw "adb install failed ($LASTEXITCODE)" }
    Write-Host "Installed. Open 'FreeReinSpike' on the phone."
}
