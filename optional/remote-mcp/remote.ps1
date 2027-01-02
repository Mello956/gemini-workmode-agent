<#
.SYNOPSIS
    Unified single-entrypoint CLI for gemini-workmode-agent V2.0 Remote MCP.
.DESCRIPTION
    Pure ASCII source for full Windows PowerShell 5.1 and PowerShell 7+ compatibility.
    Commands:
      .\remote.ps1 quickstart - 2-question onboarding wizard (auto-fills tunnel URL, TOTP QR, doctor)
      .\remote.ps1 pair       - Copy MCP URL, open Gemini connectors, auto-lock DCR after binding
      .\remote.ps1 ui         - Open on-demand loopback-only status dashboard (127.0.0.1:8788)
      .\remote.ps1 setup      - Interactive or non-interactive initialization wizard (-Profile file|script)
      .\remote.ps1 doctor     - Actionable diagnostics and one-line fix hints (-NoPublic -AsJson)
      .\remote.ps1 root       - Manage whitelisted dirs: root list | root add <path> | root remove <id|path>
      .\remote.ps1 backup     - Back up config.json into .backups\
      .\remote.ps1 restore    - Restore config.json from latest (or -BackupFile) backup
      .\remote.ps1 start      - Start local server silently in background (or -Foreground)
      .\remote.ps1 stop       - 1-second emergency stop (-StopTunnel -RevokeAllTokens)
      .\remote.ps1 disable    - Stop server, close tunnel, remove autostart, revoke tokens (keeps backup)
      .\remote.ps1 uninstall  - Disable everything and optionally purge data dir (-PurgeData)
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
    [ValidateSet("quickstart", "pair", "ui", "setup", "doctor", "root", "backup", "restore", "start", "stop", "disable", "uninstall", "restart", "lock", "unlock", "revoke", "status", "logs", "autostart", "help")]
    [string]$Command = "help",

    [Parameter(Position = 1)]
    [string]$SubCommand = "",

    [Parameter(Position = 2)]
    [string]$Target = "",

    [string]$ConfigPath = "",

    # setup options
    [string]$WorkspacePath = "",
    [string]$PublicBaseUrl = "",
    [int]$Port = 8787,
    [ValidateSet("file", "script", "python-advanced")]
    [string]$Profile = "file",
    [string]$ScriptsPath = "",
    [switch]$ConfirmAdvanced,
    [switch]$EnableTotp,
    [switch]$EnableBrowser,
    [string[]]$BrowserAllowedDomains = @(),
    [switch]$EnableTier3SafeCmd,
    [switch]$SkipVenvSync,
    [switch]$NonInteractive,
    [switch]$Force,

    # doctor / quickstart / pair options
    [switch]$NoPublic,
    [string]$Network = "",
    [switch]$NoTotp,
    [int]$Timeout = 180,
    [switch]$NoOpen,
    [switch]$NoClipboard,
    [switch]$NoAutoLock,

    # root options
    [ValidateSet("ro", "rw")]
    [string]$Mode = "ro",
    [string]$RootId = "",
    [switch]$AllowCodeWrite,
    [string]$Description = "",

    # backup / restore options
    [string]$BackupFile = "",
    [switch]$List,

    # start options
    [switch]$Foreground,
    [ValidateSet("debug", "info", "warning", "error")]
    [string]$LogLevel = "info",

    # stop / uninstall options
    [switch]$StopTunnel,
    [switch]$RevokeAllTokens,
    [ValidateSet("auto", "tailscale", "cloudflare", "none")]
    [string]$TunnelMode = "auto",
    [string]$CloudflareTunnelName = "gemini-remote-mcp",
    [switch]$PurgeData,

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
        Write-Host "  quickstart 2-question guided setup (auto tunnel URL, TOTP QR, doctor check)"
        Write-Host "  pair       Copy MCP URL, open Gemini connectors, auto-lock DCR once bound"
        Write-Host "  ui         Open on-demand loopback-only local dashboard (127.0.0.1:8788)"
        Write-Host "  setup      Initialize venv, password, profile (file/script), and config.json"
        Write-Host "  doctor     Run actionable self-checks with one-line fix hints"
        Write-Host "  root       Manage whitelisted dirs (list / add <path> / remove <id|path>)"
        Write-Host "  backup     Back up config.json into .backups\"
        Write-Host "  restore    Restore config.json from latest backup (or -BackupFile)"
        Write-Host "  start      Start local MCP server in background (-Foreground for console)"
        Write-Host "  stop       1s emergency stop (-StopTunnel -RevokeAllTokens)"
        Write-Host "  disable    Stop server, close tunnel, remove autostart, revoke tokens"
        Write-Host "  uninstall  Disable everything and optionally delete data dir (-PurgeData)"
        Write-Host "  restart    Restart local MCP server"
        Write-Host "  lock       Disable public dynamic OAuth registration (auto-restarts if running)"
        Write-Host "  unlock     Re-enable dynamic OAuth registration (auto-restarts if running)"
        Write-Host "  revoke     Revoke all active OAuth tokens and authorization codes"
        Write-Host "  status     Show live health status and validated config summary"
        Write-Host "  logs       View recent audit log entries (-BlockedOnly -Tail 30)"
        Write-Host "  autostart  Manage Windows logon autostart (-Status / -Uninstall)"
        exit 0
    }

    "quickstart" {
        $py = Get-VenvPython
        $qsArgs = @("-m", "remote_mcp.cli", "quickstart", "--config", $ConfigPath, "--port", $Port.ToString())
        if ($PSBoundParameters.ContainsKey("Profile")) { $qsArgs += @("--purpose", $Profile) }
        if (-not [string]::IsNullOrWhiteSpace($Network)) { $qsArgs += @("--network", $Network) }
        if (-not [string]::IsNullOrWhiteSpace($WorkspacePath)) { $qsArgs += @("--workspace", $WorkspacePath) }
        if (-not [string]::IsNullOrWhiteSpace($PublicBaseUrl)) { $qsArgs += @("--public-url", $PublicBaseUrl) }
        if ($NoTotp) { $qsArgs += "--no-totp" }
        if ($ConfirmAdvanced) { $qsArgs += "--confirm-advanced" }
        if ($NonInteractive) { $qsArgs += "--non-interactive" }
        if ($AsJson) { $qsArgs += "--json" }
        & $py @qsArgs
        $qsCode = $LASTEXITCODE
        if ($qsCode -ne 0 -or $NonInteractive) { exit $qsCode }
        $ansAuto = Read-Host "Register silent logon autostart and start server now (stays alive after closing window)? [Y/n]"
        if (-not ($ansAuto -match '^(n|no)$')) {
            & (Join-Path $ScriptsDir "install-autostart.ps1") -ConfigPath $ConfigPath -TaskName $TaskName
            try {
                Start-ScheduledTask -TaskName $TaskName -ErrorAction Stop
                Start-Sleep -Seconds 2
            } catch {
                & (Join-Path $ScriptsDir "start-remote.ps1") -ConfigPath $ConfigPath
            }
            & $py -m remote_mcp.cli doctor --config $ConfigPath
        }
        exit 0
    }

    "pair" {
        $py = Get-VenvPython
        if (-not (Test-ServerRunning $ConfigPath)) {
            & (Join-Path $ScriptsDir "start-remote.ps1") -ConfigPath $ConfigPath
            if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
        }
        # Unlock DCR before opening browser if currently locked
        try {
            $cfgObj = [System.IO.File]::ReadAllText($ConfigPath, [System.Text.Encoding]::UTF8) | ConvertFrom-Json
            if ($cfgObj.auth -and $cfgObj.auth.allow_dynamic_registration -eq $false) {
                & $py -m remote_mcp.cli lock-registration --unlock --config $ConfigPath | Out-Null
                & (Join-Path $ScriptsDir "stop-remote.ps1") -ConfigPath $ConfigPath
                & (Join-Path $ScriptsDir "start-remote.ps1") -ConfigPath $ConfigPath
            }
        } catch {}

        $pairArgs = @("-m", "remote_mcp.cli", "pair", "--config", $ConfigPath, "--timeout", $Timeout.ToString())
        if ($NoOpen) { $pairArgs += "--no-open" }
        if ($NoClipboard) { $pairArgs += "--no-clipboard" }
        if ($NoAutoLock) { $pairArgs += "--no-auto-lock" }
        if ($AsJson) { $pairArgs += "--json" }
        & $py @pairArgs
        $pairCode = $LASTEXITCODE

        if (-not $NoAutoLock -and (Test-ServerRunning $ConfigPath)) {
            Write-Host "[AUTO-RESTART] Applying updated DCR lock state to running server..." -ForegroundColor Cyan
            & (Join-Path $ScriptsDir "stop-remote.ps1") -ConfigPath $ConfigPath
            & (Join-Path $ScriptsDir "start-remote.ps1") -ConfigPath $ConfigPath
        }
        exit $pairCode
    }

    "ui" {
        $py = Get-VenvPython
        $uiPort = if ($PSBoundParameters.ContainsKey("Port")) { $Port } else { 8788 }
        $uiArgs = @("-m", "remote_mcp.cli", "ui", "--config", $ConfigPath, "--port", $uiPort.ToString())
        if ($NoOpen) { $uiArgs += "--no-open" }
        & $py @uiArgs
        exit $LASTEXITCODE
    }

    "setup" {
        $fwd = Copy-BoundParams @(
            "ConfigPath", "WorkspacePath", "PublicBaseUrl", "Port",
            "Profile", "ScriptsPath", "ConfirmAdvanced",
            "EnableTotp", "EnableBrowser", "BrowserAllowedDomains",
            "EnableTier3SafeCmd", "SkipVenvSync", "NonInteractive", "Force"
        )
        & (Join-Path $ScriptsDir "setup-remote.ps1") @fwd
        exit $LASTEXITCODE
    }

    "doctor" {
        $py = Get-VenvPython
        $docArgs = @("-m", "remote_mcp.cli", "doctor", "--config", $ConfigPath)
        if ($NoPublic) { $docArgs += "--no-public" }
        if ($AsJson) { $docArgs += "--json" }
        & $py @docArgs
        exit $LASTEXITCODE
    }

    "root" {
        $py = Get-VenvPython
        $action = if ([string]::IsNullOrWhiteSpace($SubCommand)) { "list" } else { $SubCommand.ToLower() }
        $wasRunning = ($action -in @("add", "remove")) -and (Test-ServerRunning $ConfigPath)
        switch ($action) {
            "list" {
                & $py -m remote_mcp.cli root list --config $ConfigPath
                exit $LASTEXITCODE
            }
            "add" {
                if ([string]::IsNullOrWhiteSpace($Target)) {
                    throw "Usage: .\remote.ps1 root add <path> [-Mode ro|rw] [-RootId name] [-AllowCodeWrite]"
                }
                $raArgs = @("-m", "remote_mcp.cli", "root", "add", $Target, "--mode", $Mode, "--config", $ConfigPath)
                if (-not [string]::IsNullOrWhiteSpace($RootId)) { $raArgs += @("--id", $RootId) }
                if ($AllowCodeWrite) { $raArgs += "--allow-code-write" }
                if (-not [string]::IsNullOrWhiteSpace($Description)) { $raArgs += @("--description", $Description) }
                & $py @raArgs
                if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
            }
            "remove" {
                if ([string]::IsNullOrWhiteSpace($Target)) {
                    throw "Usage: .\remote.ps1 root remove <root_id|path> [-Force]"
                }
                $rrArgs = @("-m", "remote_mcp.cli", "root", "remove", $Target, "--config", $ConfigPath)
                if ($Force) { $rrArgs += "--force" }
                & $py @rrArgs
                if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
            }
            default {
                throw "Unknown root subcommand '$SubCommand'. Use: list, add, remove."
            }
        }
        if ($wasRunning) {
            Write-Host "[AUTO-RESTART] Applying updated roots to running server..." -ForegroundColor Cyan
            & (Join-Path $ScriptsDir "stop-remote.ps1") -ConfigPath $ConfigPath
            & (Join-Path $ScriptsDir "start-remote.ps1") -ConfigPath $ConfigPath
        }
        exit $LASTEXITCODE
    }

    "backup" {
        $py = Get-VenvPython
        $bakArgs = @("-m", "remote_mcp.cli", "backup", "--config", $ConfigPath)
        if ($List) { $bakArgs += "--list" }
        & $py @bakArgs
        exit $LASTEXITCODE
    }

    "restore" {
        $py = Get-VenvPython
        $wasRunning = Test-ServerRunning $ConfigPath
        $resArgs = @("-m", "remote_mcp.cli", "restore", "--config", $ConfigPath)
        if (-not [string]::IsNullOrWhiteSpace($BackupFile)) { $resArgs += @("--backup-file", $BackupFile) }
        & $py @resArgs
        if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
        if ($wasRunning) {
            Write-Host "[AUTO-RESTART] Applying restored config to running server..." -ForegroundColor Cyan
            & (Join-Path $ScriptsDir "stop-remote.ps1") -ConfigPath $ConfigPath
            & (Join-Path $ScriptsDir "start-remote.ps1") -ConfigPath $ConfigPath
        }
        exit $LASTEXITCODE
    }

    "disable" {
        if (Test-Path -LiteralPath $ConfigPath -PathType Leaf) {
            try {
                $py = Get-VenvPython
                & $py -m remote_mcp.cli backup --config $ConfigPath | Out-Null
            } catch {}
        }
        & (Join-Path $ScriptsDir "stop-remote.ps1") -ConfigPath $ConfigPath -StopTunnel -RevokeAllTokens -TunnelMode $TunnelMode -CloudflareTunnelName $CloudflareTunnelName
        try {
            & (Join-Path $ScriptsDir "install-autostart.ps1") -TaskName $TaskName -Uninstall | Out-Null
        } catch {}
        Write-Host "[DISABLED] Remote MCP disabled (stopped, tunnel closed, autostart removed, tokens revoked). Config backup preserved." -ForegroundColor Green
        exit 0
    }

    "uninstall" {
        $dataDir = Split-Path -Parent ([System.IO.Path]::GetFullPath($ConfigPath))
        $savedBak = ""
        if (Test-Path -LiteralPath $ConfigPath -PathType Leaf) {
            try {
                $py = Get-VenvPython
                $bakOut = (& $py -m remote_mcp.cli backup --config $ConfigPath) | Out-String
                $bakObj = $bakOut | ConvertFrom-Json
                $savedBak = [string]$bakObj.backup
            } catch {}
        }
        & (Join-Path $ScriptsDir "stop-remote.ps1") -ConfigPath $ConfigPath -StopTunnel -RevokeAllTokens -TunnelMode $TunnelMode -CloudflareTunnelName $CloudflareTunnelName
        try {
            & (Join-Path $ScriptsDir "install-autostart.ps1") -TaskName $TaskName -Uninstall | Out-Null
        } catch {}
        if ($PurgeData -and (Test-Path -LiteralPath $dataDir -PathType Container)) {
            if (-not [string]::IsNullOrWhiteSpace($savedBak) -and (Test-Path -LiteralPath $savedBak -PathType Leaf)) {
                $outsideBak = Join-Path (Split-Path -Parent $dataDir) ("gemini-workmode-remote-backup-" + (Get-Date -Format "yyyyMMdd-HHmmss") + ".json")
                Copy-Item -LiteralPath $savedBak -Destination $outsideBak -Force
                Write-Host "[BACKUP] Preserved config backup at: $outsideBak" -ForegroundColor Yellow
            }
            Remove-Item -LiteralPath $dataDir -Recurse -Force
            Write-Host "[UNINSTALLED] Removed runtime data directory: $dataDir" -ForegroundColor Green
        } else {
            Write-Host "[UNINSTALLED] Service disabled and autostart removed. Runtime files kept at: $dataDir (pass -PurgeData to delete)." -ForegroundColor Green
        }
        exit 0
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
