<#
.SYNOPSIS
    1-second emergency kill switch for gemini-workmode-agent V2.0 Remote MCP Server & Tunnel.
.DESCRIPTION
    Pure ASCII source for full Windows PowerShell 5.1 and PowerShell 7+ compatibility.
    Stops the local MCP server immediately, optionally revokes all OAuth tokens, and
    safely disables Tailscale Funnel or the matching cloudflared tunnel process.
#>

[CmdletBinding()]
param(
    [string]$ConfigPath = "",
    [switch]$StopTunnel,
    [switch]$RevokeAllTokens,
    [switch]$AllInstances,
    [ValidateSet("auto", "tailscale", "cloudflare", "none")]
    [string]$TunnelMode = "auto",
    [string]$CloudflareTunnelName = "gemini-remote-mcp"
)

$ErrorActionPreference = "Continue"
$ModuleRoot = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Definition)
$DefaultDataDir = Join-Path $env:LOCALAPPDATA "gemini-workmode-remote"

if ([string]::IsNullOrWhiteSpace($ConfigPath)) {
    $ConfigPath = Join-Path $DefaultDataDir "config.json"
}

$DataDir = Split-Path -Parent ([System.IO.Path]::GetFullPath($ConfigPath))
$PidFile = Join-Path $DataDir "server.pid"

$port = 8787
if (Test-Path -LiteralPath $ConfigPath -PathType Leaf) {
    try {
        $cfg = [System.IO.File]::ReadAllText($ConfigPath, [System.Text.Encoding]::UTF8) | ConvertFrom-Json
        if ($cfg.server.port) { $port = [int]$cfg.server.port }
    } catch {}
}

$stoppedAny = $false

# 1. Stop process from server.pid
if (Test-Path -LiteralPath $PidFile -PathType Leaf) {
    $pidText = ([System.IO.File]::ReadAllText($PidFile)).Trim()
    if ($pidText -match '^\d+$') {
        $targetPid = [int]$pidText
        $proc = Get-Process -Id $targetPid -ErrorAction SilentlyContinue
        if ($null -ne $proc) {
            Stop-Process -Id $targetPid -Force -ErrorAction SilentlyContinue
            Write-Host "[OK] Stopped Remote MCP process (PID=$targetPid)." -ForegroundColor Green
            $stoppedAny = $true
        }
    }
    Remove-Item -LiteralPath $PidFile -Force -ErrorAction SilentlyContinue
}

# 2. Fallback: find matching python process running remote_mcp.cli serve (scoped by ConfigPath unless -AllInstances)
$fullConfigPath = [System.IO.Path]::GetFullPath($ConfigPath)
try {
    $strays = Get-CimInstance Win32_Process -Filter "Name = 'python.exe' OR Name = 'pythonw.exe'" -ErrorAction SilentlyContinue |
        Where-Object {
            if (-not $_.CommandLine -or $_.CommandLine -notmatch 'remote_mcp\.cli\s+serve') {
                return $false
            }
            if ($AllInstances) {
                return $true
            }
            return ($_.CommandLine.IndexOf($fullConfigPath, [System.StringComparison]::OrdinalIgnoreCase) -ge 0)
        }
    foreach ($s in $strays) {
        Stop-Process -Id $s.ProcessId -Force -ErrorAction SilentlyContinue
        Write-Host "[OK] Stopped stray Remote MCP process (PID=$($s.ProcessId))." -ForegroundColor Green
        $stoppedAny = $true
    }
} catch {}

if (-not $stoppedAny) {
    Write-Host "[INFO] No running Remote MCP server process was found." -ForegroundColor Gray
}

# 3. Optional token revocation (M3)
if ($RevokeAllTokens -and (Test-Path -LiteralPath $ConfigPath -PathType Leaf)) {
    $VenvPython = Join-Path $ModuleRoot ".venv\Scripts\python.exe"
    if (Test-Path -LiteralPath $VenvPython -PathType Leaf) {
        Write-Host "[REVOKE] Revoking all active OAuth tokens and codes..." -ForegroundColor Yellow
        & $VenvPython -m remote_mcp.cli revoke-all --config $ConfigPath
    }
}

# 4. Optional tunnel kill switch (M13: fixed Tailscale syntax & scoped cloudflared kill)
if ($StopTunnel -and $TunnelMode -ne "none") {
    $tryTailscale = ($TunnelMode -eq "auto" -or $TunnelMode -eq "tailscale")
    $tryCloudflare = ($TunnelMode -eq "auto" -or $TunnelMode -eq "cloudflare")

    if ($tryTailscale -and ($null -ne (Get-Command "tailscale" -ErrorAction SilentlyContinue))) {
        Write-Host "[STOP] Disabling Tailscale Funnel on port $port..." -ForegroundColor Yellow
        & tailscale funnel $port off 2>$null | Out-Null
        if ($LASTEXITCODE -ne 0) {
            & tailscale funnel reset 2>$null | Out-Null
        }
        Write-Host "[OK] Tailscale Funnel disabled." -ForegroundColor Green
    }

    if ($tryCloudflare) {
        try {
            $cfProcs = Get-CimInstance Win32_Process -Filter "Name = 'cloudflared.exe'" -ErrorAction SilentlyContinue |
                Where-Object {
                    ($TunnelMode -eq "cloudflare" -and [string]::IsNullOrWhiteSpace($CloudflareTunnelName)) -or
                    ($_.CommandLine -and $_.CommandLine -match [regex]::Escape($CloudflareTunnelName))
                }
            foreach ($p in $cfProcs) {
                Stop-Process -Id $p.ProcessId -Force -ErrorAction SilentlyContinue
                Write-Host "[OK] Stopped matching cloudflared tunnel process (PID=$($p.ProcessId))." -ForegroundColor Green
            }
        } catch {}
    }
}

Write-Host "[DONE] Emergency stop completed." -ForegroundColor Cyan
exit 0
