<#
.SYNOPSIS
    Start the local gemini-workmode-agent V2.0 Remote MCP Server (background hidden by default).
.DESCRIPTION
    Pure ASCII source for full Windows PowerShell 5.1 and PowerShell 7+ compatibility.
#>

[CmdletBinding()]
param(
    [string]$ConfigPath = "",
    [switch]$Foreground,
    [ValidateSet("debug", "info", "warning", "error")]
    [string]$LogLevel = "info"
)

$ErrorActionPreference = "Stop"
$ModuleRoot = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Definition)
$DefaultDataDir = Join-Path $env:LOCALAPPDATA "gemini-workmode-remote"

if ([string]::IsNullOrWhiteSpace($ConfigPath)) {
    $ConfigPath = Join-Path $DefaultDataDir "config.json"
}
if (-not (Test-Path -LiteralPath $ConfigPath -PathType Leaf)) {
    throw "Config file not found: $ConfigPath. Run .\scripts\setup-remote.ps1 first."
}

$DataDir = Split-Path -Parent ([System.IO.Path]::GetFullPath($ConfigPath))
$PidFile = Join-Path $DataDir "server.pid"
$OutLog = Join-Path $DataDir "server.stdout.log"
$ErrLog = Join-Path $DataDir "server.stderr.log"

$cfg = [System.IO.File]::ReadAllText($ConfigPath, [System.Text.Encoding]::UTF8) | ConvertFrom-Json
$bindHost = if ($cfg.server.host) { $cfg.server.host } else { "127.0.0.1" }
$bindPort = if ($cfg.server.port) { [int]$cfg.server.port } else { 8787 }
$healthUrl = "http://${bindHost}:${bindPort}/healthz"

$VenvPython = Join-Path $ModuleRoot ".venv\Scripts\python.exe"
if (-not (Test-Path -LiteralPath $VenvPython)) {
    throw "Virtual environment Python not found at: $VenvPython. Run .\scripts\setup-remote.ps1 first."
}

function Test-Health([string]$Url) {
    try {
        $resp = Invoke-RestMethod -Uri $Url -Method Get -TimeoutSec 2 -ErrorAction Stop
        return ($resp.status -eq "ok")
    } catch {
        return $false
    }
}

# Check if already running
if (Test-Path -LiteralPath $PidFile -PathType Leaf) {
    $oldPidText = ([System.IO.File]::ReadAllText($PidFile)).Trim()
    if ($oldPidText -match '^\d+$') {
        $oldProc = Get-Process -Id ([int]$oldPidText) -ErrorAction SilentlyContinue
        if ($null -ne $oldProc -and (Test-Health $healthUrl)) {
            Write-Host "[INFO] Remote MCP server is already running (PID=$oldPidText, $healthUrl)." -ForegroundColor Yellow
            exit 0
        }
    }
}

if ($Foreground) {
    Write-Host "[START] Running Remote MCP in foreground ($bindHost`:$bindPort)..." -ForegroundColor Cyan
    & $VenvPython -m remote_mcp.cli serve --config $ConfigPath --log-level $LogLevel
    exit $LASTEXITCODE
}

New-Item -ItemType Directory -Force -Path $DataDir | Out-Null

# Rotate stdout/stderr logs if they exceed 10 MB before launching a new background instance
$maxLogBytes = 10 * 1024 * 1024
foreach ($logFile in @($OutLog, $ErrLog)) {
    if (Test-Path -LiteralPath $logFile -PathType Leaf) {
        try {
            $logLen = (Get-Item -LiteralPath $logFile).Length
            if ($logLen -gt $maxLogBytes) {
                Move-Item -LiteralPath $logFile -Destination "$logFile.1" -Force
            }
        } catch {}
    }
}

$argList = @("-m", "remote_mcp.cli", "serve", "--config", $ConfigPath, "--log-level", $LogLevel)
$proc = Start-Process -FilePath $VenvPython -ArgumentList $argList -WorkingDirectory $ModuleRoot -WindowStyle Hidden -RedirectStandardOutput $OutLog -RedirectStandardError $ErrLog -PassThru

$Utf8NoBom = New-Object System.Text.UTF8Encoding($false)
[System.IO.File]::WriteAllText($PidFile, $proc.Id.ToString(), $Utf8NoBom)

$ready = $false
for ($i = 0; $i -lt 30; $i++) {
    Start-Sleep -Milliseconds 300
    if ($proc.HasExited) {
        break
    }
    if (Test-Health $healthUrl) {
        $ready = $true
        break
    }
}

if ($ready) {
    Write-Host "[OK] Remote MCP started silently in background (PID=$($proc.Id))." -ForegroundColor Green
    Write-Host "     Health : $healthUrl" -ForegroundColor Gray
    Write-Host "     Logs   : $ErrLog" -ForegroundColor Gray
    exit 0
} else {
    Write-Host "[ERROR] Remote MCP failed to become healthy within timeout." -ForegroundColor Red
    if (Test-Path -LiteralPath $ErrLog) {
        Write-Host "--- Recent stderr ---" -ForegroundColor Yellow
        Get-Content -LiteralPath $ErrLog -Tail 20
    }
    exit 1
}
