<#
.SYNOPSIS
    1-second emergency kill switch for gemini-workmode-agent V2.0 Remote MCP Server & Tunnel.
.DESCRIPTION
    Pure ASCII source for full Windows PowerShell 5.1 and PowerShell 7+ compatibility.
    Stops the local MCP server immediately and optionally shuts down Tailscale Funnel / cloudflared.
#>

[CmdletBinding()]
param(
    [string]$ConfigPath = "",
    [switch]$StopTunnel,
    [ValidateSet("auto", "tailscale", "cloudflare", "none")]
    [string]$TunnelMode = "auto"
)

$ErrorActionPreference = "Continue"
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

# 2. Fallback: find any stray python process running remote_mcp.cli serve
try {
    $strays = Get-CimInstance Win32_Process -Filter "Name = 'python.exe' OR Name = 'pythonw.exe'" -ErrorAction SilentlyContinue |
        Where-Object { $_.CommandLine -and $_.CommandLine -match 'remote_mcp\.cli\s+serve' }
    foreach ($s in $strays) {
        Stop-Process -Id $s.ProcessId -Force -ErrorAction SilentlyContinue
        Write-Host "[OK] Stopped stray Remote MCP process (PID=$($s.ProcessId))." -ForegroundColor Green
        $stoppedAny = $true
    }
} catch {}

if (-not $stoppedAny) {
    Write-Host "[INFO] No running Remote MCP server process was found." -ForegroundColor Gray
}

# 3. Optional tunnel kill switch
if ($StopTunnel -and $TunnelMode -ne "none") {
    $tryTailscale = ($TunnelMode -eq "auto" -or $TunnelMode -eq "tailscale")
    $tryCloudflare = ($TunnelMode -eq "auto" -or $TunnelMode -eq "cloudflare")

    if ($tryTailscale -and ($null -ne (Get-Command "tailscale" -ErrorAction SilentlyContinue))) {
        Write-Host "[STOP] Disabling Tailscale Funnel on port $port..." -ForegroundColor Yellow
        & tailscale funnel --bg=false $port off 2>$null | Out-Null
        if ($LASTEXITCODE -ne 0) {
            & tailscale funnel reset 2>$null | Out-Null
        }
        Write-Host "[OK] Tailscale Funnel disabled." -ForegroundColor Green
    }

    if ($tryCloudflare) {
        $cfProcs = Get-Process -Name "cloudflared" -ErrorAction SilentlyContinue
        if ($cfProcs) {
            foreach ($p in $cfProcs) {
                Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue
                Write-Host "[OK] Stopped cloudflared process (PID=$($p.Id))." -ForegroundColor Green
            }
        }
    }
}

Write-Host "[DONE] Emergency stop completed." -ForegroundColor Cyan
exit 0
