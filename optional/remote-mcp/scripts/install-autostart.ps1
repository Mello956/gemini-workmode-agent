<#
.SYNOPSIS
    Register, inspect, or remove a silent Windows Task Scheduler logon task for Remote MCP.
.DESCRIPTION
    Pure ASCII source for full Windows PowerShell 5.1 and PowerShell 7+ compatibility.
    Uses current-user ONLOGON trigger (no UAC elevation required) with hidden PowerShell window.
#>

[CmdletBinding()]
param(
    [string]$TaskName = "GeminiWorkModeRemoteMCP",
    [string]$ConfigPath = "",
    [switch]$Uninstall,
    [switch]$Status
)

$ErrorActionPreference = "Stop"
$ScriptsDir = Split-Path -Parent $MyInvocation.MyCommand.Definition
$StartScript = Join-Path $ScriptsDir "start-remote.ps1"
$DefaultDataDir = Join-Path $env:LOCALAPPDATA "gemini-workmode-remote"

if ([string]::IsNullOrWhiteSpace($ConfigPath)) {
    $ConfigPath = Join-Path $DefaultDataDir "config.json"
}

if ($Status) {
    & schtasks.exe /Query /TN $TaskName /FO LIST /V
    exit $LASTEXITCODE
}

if ($Uninstall) {
    & schtasks.exe /Delete /TN $TaskName /F
    if ($LASTEXITCODE -eq 0) {
        Write-Host "[OK] Removed autostart scheduled task '$TaskName'." -ForegroundColor Green
    } else {
        Write-Host "[INFO] Scheduled task '$TaskName' was not found or could not be removed." -ForegroundColor Yellow
    }
    exit 0
}

if (-not (Test-Path -LiteralPath $ConfigPath -PathType Leaf)) {
    throw "Config file not found at '$ConfigPath'. Run .\scripts\setup-remote.ps1 first."
}

$psExe = (Get-Command "powershell.exe" -ErrorAction Stop).Source
$taskArgs = "-NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -File `"$StartScript`" -ConfigPath `"$ConfigPath`""
$taskCmd = "`"$psExe`" $taskArgs"

$registered = $false
try {
    $action = New-ScheduledTaskAction -Execute $psExe -Argument $taskArgs
    $trigger = New-ScheduledTaskTrigger -AtLogOn -User $env:USERNAME
    $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
    Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger -Settings $settings -Force | Out-Null
    $registered = $true
} catch {
    Write-Host "[INFO] Register-ScheduledTask unavailable; falling back to schtasks.exe: $($_.Exception.Message)" -ForegroundColor DarkYellow
}

if (-not $registered) {
    & schtasks.exe /Create /TN $TaskName /TR $taskCmd /SC ONLOGON /RL LIMITED /F
    if ($LASTEXITCODE -ne 0) {
        throw "schtasks.exe failed with exit code $LASTEXITCODE"
    }
}

Write-Host "[OK] Registered silent logon autostart task: $TaskName" -ForegroundColor Green
Write-Host "     Command  : $taskCmd" -ForegroundColor Gray
Write-Host "     Remove   : powershell -ExecutionPolicy Bypass -File .\scripts\install-autostart.ps1 -Uninstall" -ForegroundColor Gray
