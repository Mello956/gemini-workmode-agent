<#
.SYNOPSIS
    Unified single-entrypoint CLI for gemini-workmode-agent V2.0 Remote MCP.
.DESCRIPTION
    Pure ASCII source for full Windows PowerShell 5.1 and PowerShell 7+ compatibility.
    Commands:
      .\remote.ps1 setup      - Interactive or non-interactive initialization wizard
      .\remote.ps1 start      - Start local server silently in background (or -Foreground)
      .\remote.ps1 stop       - 1-second emergency stop (-StopTunnel -RevokeAllTokens)
      .\remote.ps1 restart    - Restart local server cleanly
      .\remote.ps1 lock       - Disable public dynamic registration (auto-restarts if running)
      .\remote.ps1 unlock     - Re-enable dynamic registration (auto-restarts if running)
      .\remote.ps1 revoke     - Immediately revoke all active OAuth tokens and auth codes
      .\remote.ps1 status     - Check live server health and validated configuration summary
      .\remote.ps1 logs       - View recent audit records (-BlockedOnly -Tail 30 -AsJson)
      .\remote.ps1 autostart  - Register/remove/check silent Windows logon autostart task
#>

[CmdletBinding()]
param(
    [Parameter(Position = 0)]
    [ValidateSet("setup", "start", "stop", "restart", "lock", "unlock", "revoke", "status", "logs", "autostart", "help")]
    [string]$Command = "help",

    [string]$ConfigPath = "",

    # setup options
    [string]$WorkspacePath = "",
    [string]$PublicBaseUrl = "",
    [int]$Port = 8787,
    [switch]$EnableTotp,
    [switch]$EnableBrowser,
    [string[]]$BrowserAllowedDomains = @(),
    [switch]$EnableTier3SafeCmd,
    [switch]$SkipVenvSync,
    [switch]$NonInteractive,
    [switch]$Force,

    # start options
    [switch]$Foreground,
    [ValidateSet("debug", "info", "warning", "error")]
    [string]$LogLevel = "info",

    # stop options
    [switch]$StopTunnel,
    [switch]$RevokeAllTokens,
    [ValidateSet("auto", "tailscale", "cloudflare", "none")]
    [string]$TunnelMode = "auto",
    [string]$CloudflareTunnelName = "gemini-remote-mcp",

    # logs options
    [string]$AuditLogPath = "",
    [int]$Tail = 30,
    [switch]$BlockedOnly,
    [switch]$AsJson,

    # autostart options
    [string]$TaskName = "GeminiWorkModeRemoteMCP",
    [switch]$Uninstall,
    [switch]$Status
)

$ErrorActionPreference = "Stop"
$ModuleRoot = Split-Path -Parent $MyInvocation.MyCommand.Definition
$ScriptsDir = Join-Path $ModuleRoot "scripts"
$DefaultDataDir = Join-Path $env:LOCALAPPDATA "gemini-workmode-remote"

if ([string]::IsNullOrWhiteSpace($ConfigPath)) {
    $ConfigPath = Join-Path $DefaultDataDir "config.json"
}

function Copy-BoundParams([string[]]$AllowedNames) {
    $tbl = @{}
    foreach ($name in $AllowedNames) {
        if ($script:PSBoundParameters.ContainsKey($name)) {
            $tbl[$name] = $script:PSBoundParameters[$name]
        }
    }
    return $tbl
}

function Get-VenvPython {
    $py = Join-Path $ModuleRoot ".venv\Scripts\python.exe"
    if (-not (Test-Path -LiteralPath $py -PathType Leaf)) {
        throw "Python venv not found at '$py'. Run '.\remote.ps1 setup' first."
    }
    return $py
}

function Test-ServerRunning([string]$CfgFile) {
    if (-not (Test-Path -LiteralPath $CfgFile -PathType Leaf)) {
        return $false
    }
    $bindHost = "127.0.0.1"
    $bindPort = 8787
    try {
        $cfg = [System.IO.File]::ReadAllText($CfgFile, [System.Text.Encoding]::UTF8) | ConvertFrom-Json
        if ($cfg.server.host) { $bindHost = $cfg.server.host }
        if ($cfg.server.port) { $bindPort = [int]$cfg.server.port }
    } catch {}

    try {
        $resp = Invoke-RestMethod -Uri "http://${bindHost}:${bindPort}/healthz" -Method Get -TimeoutSec 2 -ErrorAction Stop
        return ($resp.status -eq "ok")
    } catch {
        return $false
    }
}

switch ($Command) {
    "help" {
        Write-Host "gemini-workmode-agent V2.0 - Unified Remote MCP Controller" -ForegroundColor Cyan
        Write-Host ""
        Write-Host "Usage: .\remote.ps1 <command> [options]" -ForegroundColor White
        Write-Host ""
        Write-Host "  setup      Initialize venv, master password, TOTP, and lean config.json"
        Write-Host "  start      Start local MCP server in background (-Foreground for console)"
        Write-Host "  stop       1s emergency stop (-StopTunnel -RevokeAllTokens)"
        Write-Host "  restart    Restart local MCP server"
        Write-Host "  lock       Disable public dynamic OAuth registration (auto-restarts if running)"
        Write-Host "  unlock     Re-enable dynamic OAuth registration (auto-restarts if running)"
        Write-Host "  revoke     Revoke all active OAuth tokens and authorization codes"
        Write-Host "  status     Show live health status and validated config summary"
        Write-Host "  logs       View recent audit log entries (-BlockedOnly -Tail 30)"
        Write-Host "  autostart  Manage Windows logon autostart (-Status / -Uninstall)"
        exit 0
    }

    "setup" {
        $fwd = Copy-BoundParams @(
            "ConfigPath", "WorkspacePath", "PublicBaseUrl", "Port",
            "EnableTotp", "EnableBrowser", "BrowserAllowedDomains",
            "EnableTier3SafeCmd", "SkipVenvSync", "NonInteractive", "Force"
        )
        & (Join-Path $ScriptsDir "setup-remote.ps1") @fwd
        exit $LASTEXITCODE
    }

    "start" {
        $fwd = Copy-BoundParams @("ConfigPath", "Foreground", "LogLevel")
        & (Join-Path $ScriptsDir "start-remote.ps1") @fwd
        exit $LASTEXITCODE
    }

    "stop" {
        $fwd = Copy-BoundParams @("ConfigPath", "StopTunnel", "RevokeAllTokens", "TunnelMode", "CloudflareTunnelName")
        & (Join-Path $ScriptsDir "stop-remote.ps1") @fwd
        exit $LASTEXITCODE
    }

    "restart" {
        & (Join-Path $ScriptsDir "stop-remote.ps1") -ConfigPath $ConfigPath
        & (Join-Path $ScriptsDir "start-remote.ps1") -ConfigPath $ConfigPath -LogLevel $LogLevel
        exit $LASTEXITCODE
    }

    "lock" {
        $py = Get-VenvPython
        $wasRunning = Test-ServerRunning $ConfigPath
        & $py -m remote_mcp.cli lock-registration --config $ConfigPath
        if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
        if ($wasRunning) {
            Write-Host "[AUTO-RESTART] Applying locked DCR state to running server..." -ForegroundColor Cyan
            & (Join-Path $ScriptsDir "stop-remote.ps1") -ConfigPath $ConfigPath
            & (Join-Path $ScriptsDir "start-remote.ps1") -ConfigPath $ConfigPath
            exit $LASTEXITCODE
        }
        exit 0
    }

    "unlock" {
        $py = Get-VenvPython
        $wasRunning = Test-ServerRunning $ConfigPath
        & $py -m remote_mcp.cli lock-registration --unlock --config $ConfigPath
        if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
        if ($wasRunning) {
            Write-Host "[AUTO-RESTART] Applying unlocked DCR state to running server..." -ForegroundColor Cyan
            & (Join-Path $ScriptsDir "stop-remote.ps1") -ConfigPath $ConfigPath
            & (Join-Path $ScriptsDir "start-remote.ps1") -ConfigPath $ConfigPath
            exit $LASTEXITCODE
        }
        exit 0
    }

    "revoke" {
        $py = Get-VenvPython
        & $py -m remote_mcp.cli revoke-all --config $ConfigPath
        exit $LASTEXITCODE
    }

    "status" {
        $py = Get-VenvPython
        $running = Test-ServerRunning $ConfigPath
        $dataDir = Split-Path -Parent ([System.IO.Path]::GetFullPath($ConfigPath))
        $pidFile = Join-Path $dataDir "server.pid"
        $pidVal = if (Test-Path -LiteralPath $pidFile -PathType Leaf) { ([System.IO.File]::ReadAllText($pidFile)).Trim() } else { "none" }
        if ($running) {
            Write-Output "[RUNNING] Remote MCP server is healthy (PID=$pidVal)."
        } else {
            Write-Output "[STOPPED] Remote MCP server is not running."
        }
        if (Test-Path -LiteralPath $ConfigPath -PathType Leaf) {
            & $py -m remote_mcp.cli check-config --config $ConfigPath
            exit $LASTEXITCODE
        }
        exit 0
    }

    "logs" {
        $resolvedAudit = $AuditLogPath
        if ([string]::IsNullOrWhiteSpace($resolvedAudit)) {
            $dataDir = Split-Path -Parent ([System.IO.Path]::GetFullPath($ConfigPath))
            $resolvedAudit = Join-Path $dataDir "audit.jsonl"
            if (Test-Path -LiteralPath $ConfigPath -PathType Leaf) {
                try {
                    $cfg = [System.IO.File]::ReadAllText($ConfigPath, [System.Text.Encoding]::UTF8) | ConvertFrom-Json
                    if ($cfg.storage -and $cfg.storage.audit_log_path) {
                        $resolvedAudit = [Environment]::ExpandEnvironmentVariables($cfg.storage.audit_log_path)
                    }
                } catch {}
            }
        }
        $fwd = Copy-BoundParams @("Tail", "BlockedOnly", "AsJson")
        $fwd["AuditLogPath"] = $resolvedAudit
        & (Join-Path $ScriptsDir "view-audit.ps1") @fwd
        exit $LASTEXITCODE
    }

    "autostart" {
        $fwd = Copy-BoundParams @("ConfigPath", "TaskName", "Uninstall", "Status")
        & (Join-Path $ScriptsDir "install-autostart.ps1") @fwd
        exit $LASTEXITCODE
    }
}
