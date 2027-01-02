<#
.SYNOPSIS
    End-to-end smoke test for V2.0 Windows PowerShell ops scripts (setup, start, health, audit, stop).
.DESCRIPTION
    Pure ASCII source for full Windows PowerShell 5.1 and PowerShell 7+ compatibility.
#>

$ErrorActionPreference = "Stop"

$TestsDir = Split-Path -Parent $MyInvocation.MyCommand.Definition
$ModuleRoot = Split-Path -Parent $TestsDir
$ScriptsDir = Join-Path $ModuleRoot "scripts"

$TempRoot = Join-Path $env:TEMP ("rmcp-scripts-test-" + [Guid]::NewGuid().ToString("N"))
$DataDir = Join-Path $TempRoot "data"
$WsDir = Join-Path $TempRoot "workspace"
$ConfigPath = Join-Path $DataDir "config.json"
$AuditPath = Join-Path $DataDir "audit.jsonl"
$TestPort = 18793

function Assert-True([bool]$Cond, [string]$Msg) {
    if (-not $Cond) {
        throw "ASSERTION FAILED: $Msg"
    }
    Write-Host "  [PASS] $Msg" -ForegroundColor Green
}

try {
    New-Item -ItemType Directory -Force -Path $WsDir | Out-Null
    $env:REMOTE_MCP_SETUP_PASSWORD = "ScriptTestPassword#2026"
    $RemoteCli = Join-Path $ModuleRoot "remote.ps1"

    Write-Host "`n[1/4] Testing unified remote.ps1 setup (-NonInteractive -SkipVenvSync)..." -ForegroundColor Cyan
    & $RemoteCli setup -ConfigPath $ConfigPath -WorkspacePath $WsDir -Port $TestPort -SkipVenvSync -NonInteractive
    Assert-True ($LASTEXITCODE -eq 0) "remote.ps1 setup exited 0"
    Assert-True (Test-Path -LiteralPath $ConfigPath -PathType Leaf) "config.json was created"

    $cfgBytes = [System.IO.File]::ReadAllBytes($ConfigPath)
    $hasBom = ($cfgBytes.Length -ge 3 -and $cfgBytes[0] -eq 0xEF -and $cfgBytes[1] -eq 0xBB -and $cfgBytes[2] -eq 0xBF)
    Assert-True (-not $hasBom) "config.json is UTF-8 without BOM"

    $cfgText = [System.IO.File]::ReadAllText($ConfigPath, [System.Text.Encoding]::UTF8)
    $cfgLines = ($cfgText -split "`r?`n").Count
    Assert-True ($cfgLines -le 40) "lean config.json stays compact (<= 40 lines, got $cfgLines)"
    Assert-True (-not $cfgText.Contains("ScriptTestPassword#2026")) "plaintext password is NOT written to config.json"
    Assert-True ($cfgText.Contains("scrypt`$131072`$")) "OWASP scrypt N=2^17 hash is present in config.json"
    Assert-True (-not $cfgText.Contains("pytest_run")) "unsafe pytest_run preset is NOT in default config.json"

    Write-Host "`n[2/4] Testing remote.ps1 start, status, and live /healthz probe..." -ForegroundColor Cyan
    & $RemoteCli start -ConfigPath $ConfigPath
    Assert-True ($LASTEXITCODE -eq 0) "remote.ps1 start exited 0"

    $health = Invoke-RestMethod -Uri "http://127.0.0.1:$TestPort/healthz" -Method Get -TimeoutSec 3
    Assert-True ($health.status -eq "ok") "Live /healthz returned status=ok"
    Assert-True ($null -eq $health.version) "Live /healthz does not disclose server version"

    $meta = Invoke-RestMethod -Uri "http://127.0.0.1:$TestPort/.well-known/oauth-authorization-server" -Method Get -TimeoutSec 3
    Assert-True ($meta.code_challenge_methods_supported -contains "S256") "Live OAuth metadata advertises PKCE S256"
    Assert-True (-not [string]::IsNullOrWhiteSpace($meta.registration_endpoint)) "DCR endpoint initially enabled before lock"

    $statusOut = (& $RemoteCli status -ConfigPath $ConfigPath) | Out-String
    Assert-True ($LASTEXITCODE -eq 0 -and $statusOut -match "RUNNING") "remote.ps1 status reports RUNNING"

    Write-Host "`n[3/4] Testing remote.ps1 logs & lock (auto-restart live apply)..." -ForegroundColor Cyan
    Assert-True (Test-Path -LiteralPath $AuditPath -PathType Leaf) "audit.jsonl was created adjacent to lean config.json"
    $auditOut = (& $RemoteCli logs -ConfigPath $ConfigPath -AsJson) | Out-String
    Assert-True ($auditOut -match "server_initialized") "remote.ps1 logs returns startup audit record"

    $lockOut = (& $RemoteCli lock -ConfigPath $ConfigPath) | Out-String
    Assert-True ($LASTEXITCODE -eq 0 -and $lockOut -match "LOCKED") "remote.ps1 lock disables DCR and auto-restarts"

    $metaAfterLock = Invoke-RestMethod -Uri "http://127.0.0.1:$TestPort/.well-known/oauth-authorization-server" -Method Get -TimeoutSec 3
    Assert-True ([string]::IsNullOrWhiteSpace($metaAfterLock.registration_endpoint)) "Live server immediately drops registration_endpoint after remote.ps1 lock"

    Write-Host "`n[4/4] Testing remote.ps1 stop (-RevokeAllTokens 1-second emergency stop)..." -ForegroundColor Cyan
    & $RemoteCli stop -ConfigPath $ConfigPath -RevokeAllTokens
    Assert-True ($LASTEXITCODE -eq 0) "remote.ps1 stop exited 0"

    Start-Sleep -Milliseconds 400
    $stillUp = $false
    try {
        $null = Invoke-RestMethod -Uri "http://127.0.0.1:$TestPort/healthz" -Method Get -TimeoutSec 1 -ErrorAction Stop
        $stillUp = $true
    } catch {
        $stillUp = $false
    }
    Assert-True (-not $stillUp) "Server is unreachable immediately after stop-remote.ps1"

    Write-Host "`n[5/6] Testing view-audit.ps1 -BlockedOnly across >150 normal records..." -ForegroundColor Cyan
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.AppendLine('{"ts":"2027-01-01T00:00:00Z","event_type":"security_block","action":"read_file","status":"denied","target":"workspace:.env","detail":{"reason":"needle_block"}}')
    for ($i = 0; $i -lt 160; $i++) {
        [void]$sb.AppendLine('{"ts":"2027-01-01T00:01:00Z","event_type":"tool_call","action":"list_files","status":"ok","target":"workspace:.","detail":{}}')
    }
    [System.IO.File]::WriteAllText($AuditPath, $sb.ToString(), $utf8NoBom)
    $blockedOut = (& $RemoteCli logs -ConfigPath $ConfigPath -BlockedOnly -Tail 5 -AsJson) | Out-String
    Assert-True ($LASTEXITCODE -eq 0 -and $blockedOut -match "needle_block") "logs -BlockedOnly finds security_block buried under 160 ok entries"

    Write-Host "`n[6/6] Testing setup -EnableTotp auto-migrates totp_secret out of config.json..." -ForegroundColor Cyan
    $totpDataDir = Join-Path $TempRoot "data-totp"
    $totpCfgPath = Join-Path $totpDataDir "config.json"
    $prevBackend = $env:PYTHON_KEYRING_BACKEND
    try {
        # Force keyring fail backend so test uses isolated totp.secret file without touching host Credential Manager
        $env:PYTHON_KEYRING_BACKEND = "keyring.backends.fail.Keyring"
        & $RemoteCli setup -ConfigPath $totpCfgPath -WorkspacePath $WsDir -Port ($TestPort + 1) -EnableTotp -SkipVenvSync -NonInteractive | Out-Null
        Assert-True ($LASTEXITCODE -eq 0) "setup -EnableTotp exited 0"
    } finally {
        if ($null -eq $prevBackend) {
            Remove-Item Env:PYTHON_KEYRING_BACKEND -ErrorAction SilentlyContinue
        } else {
            $env:PYTHON_KEYRING_BACKEND = $prevBackend
        }
    }
    $totpCfgObj = [System.IO.File]::ReadAllText($totpCfgPath, [System.Text.Encoding]::UTF8) | ConvertFrom-Json
    Assert-True ($totpCfgObj.auth.totp_enabled -eq $true) "totp_enabled is true in config.json"
    Assert-True ($null -eq $totpCfgObj.auth.totp_secret -or [string]::IsNullOrWhiteSpace([string]$totpCfgObj.auth.totp_secret)) "plaintext totp_secret is scrubbed from config.json"
    Assert-True (Test-Path -LiteralPath (Join-Path $totpDataDir "totp.secret") -PathType Leaf) "totp.secret fallback file was created"

    Write-Host "`n[7/7] Testing Stage 1 CLI (doctor, root add/remove, backup/restore, -Profile script)..." -ForegroundColor Cyan
    $extraProj = Join-Path $TempRoot "extra-proj"
    New-Item -ItemType Directory -Force -Path $extraProj | Out-Null
    $addOut = (& $RemoteCli root add $extraProj -Mode ro -ConfigPath $ConfigPath) | Out-String
    Assert-True ($LASTEXITCODE -eq 0 -and $addOut -match '"id": "extra-proj"') "remote.ps1 root add succeeded"
    $rmOut = (& $RemoteCli root remove "extra-proj" -ConfigPath $ConfigPath) | Out-String
    Assert-True ($LASTEXITCODE -eq 0 -and $rmOut -match '"remaining": 1') "remote.ps1 root remove succeeded"

    $bakOut = (& $RemoteCli backup -ConfigPath $ConfigPath) | Out-String
    Assert-True ($LASTEXITCODE -eq 0 -and $bakOut -match '"ok": true') "remote.ps1 backup succeeded"
    $resOut = (& $RemoteCli restore -ConfigPath $ConfigPath) | Out-String
    Assert-True ($LASTEXITCODE -eq 0 -and $resOut -match '"ok": true') "remote.ps1 restore succeeded"

    $docOut = (& $RemoteCli doctor -ConfigPath $ConfigPath -NoPublic -AsJson) | Out-String
    Assert-True ($docOut -match '"local_service"') "remote.ps1 doctor emits structured local_service check"

    $scriptDataDir = Join-Path $TempRoot "data-script"
    $scriptCfgPath = Join-Path $scriptDataDir "config.json"
    $roScriptsDir = Join-Path $TempRoot "ro-scripts"
    & $RemoteCli setup -ConfigPath $scriptCfgPath -WorkspacePath $WsDir -ScriptsPath $roScriptsDir -Profile script -Port ($TestPort + 2) -SkipVenvSync -NonInteractive | Out-Null
    Assert-True ($LASTEXITCODE -eq 0) "setup -Profile script exited 0"
    Assert-True (Test-Path -LiteralPath (Join-Path $roScriptsDir "sys_status.py") -PathType Leaf) "setup -Profile script copies sys_status.py to read-only scripts dir"
    $scriptCfgObj = [System.IO.File]::ReadAllText($scriptCfgPath, [System.Text.Encoding]::UTF8) | ConvertFrom-Json
    Assert-True ($scriptCfgObj.features.enable_tier3_safe_cmd -eq $true) "script profile enables tier3_safe_cmd"
    Assert-True ($scriptCfgObj.safe_commands.dangerously_allow_writable_script_exec -eq $false) "script profile keeps dangerously_allow_writable_script_exec false"

    Write-Host "`nALL V2.0 OPS SCRIPT SMOKE TESTS PASSED!" -ForegroundColor Green
    exit 0
}
finally {
    Remove-Item Env:REMOTE_MCP_SETUP_PASSWORD -ErrorAction SilentlyContinue
    try {
        & (Join-Path $ScriptsDir "stop-remote.ps1") -ConfigPath $ConfigPath | Out-Null
    } catch {}
    if (Test-Path -LiteralPath $TempRoot) {
        Remove-Item -LiteralPath $TempRoot -Recurse -Force -ErrorAction SilentlyContinue
    }
}
