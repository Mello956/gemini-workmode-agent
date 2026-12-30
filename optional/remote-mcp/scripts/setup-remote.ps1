<#
.SYNOPSIS
    Interactive or non-interactive setup wizard for gemini-workmode-agent V2.0 Remote MCP.
.DESCRIPTION
    Pure ASCII source for full Windows PowerShell 5.1 and PowerShell 7+ compatibility.
    Stores runtime config, scrypt password hash, SQLite OAuth DB, and audit logs under
    %LOCALAPPDATA%\gemini-workmode-remote (outside the Git repository) with tightened user ACLs.
#>

[CmdletBinding()]
param(
    [string]$ConfigPath = "",
    [string]$WorkspacePath = "",
    [string]$PublicBaseUrl = "",
    [int]$Port = 8787,
    [switch]$EnableTotp,
    [switch]$EnableBrowser,
    [string[]]$BrowserAllowedDomains = @(),
    [switch]$EnableTier3SafeCmd,
    [switch]$SkipVenvSync,
    [switch]$NonInteractive,
    [switch]$Force
)

$ErrorActionPreference = "Stop"
$Utf8NoBom = New-Object System.Text.UTF8Encoding($false)
$ModuleRoot = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Definition)
$DefaultDataDir = Join-Path $env:LOCALAPPDATA "gemini-workmode-remote"

if ([string]::IsNullOrWhiteSpace($ConfigPath)) {
    $ConfigPath = Join-Path $DefaultDataDir "config.json"
}
$DataDir = Split-Path -Parent ([System.IO.Path]::GetFullPath($ConfigPath))

function Test-Cli([string]$Name) {
    return ($null -ne (Get-Command $Name -ErrorAction SilentlyContinue))
}

function Write-Utf8NoBom([string]$Path, [string]$Text) {
    $parent = Split-Path -Parent $Path
    if (-not (Test-Path -LiteralPath $parent)) {
        New-Item -ItemType Directory -Force -Path $parent | Out-Null
    }
    [System.IO.File]::WriteAllText($Path, $Text, $Utf8NoBom)
}

function ConvertFrom-SecureStringPlain([System.Security.SecureString]$Sec) {
    $bstr = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($Sec)
    try {
        return [System.Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr)
    } finally {
        [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)
    }
}

Write-Host "============================================================" -ForegroundColor DarkCyan
Write-Host "  gemini-workmode-agent V2.0 - Remote MCP Setup" -ForegroundColor White
Write-Host "============================================================" -ForegroundColor DarkCyan

# [1/5] Python venv setup
Write-Host "`n[1/5] Checking Python environment (.venv)..." -ForegroundColor Cyan
$VenvPython = Join-Path $ModuleRoot ".venv\Scripts\python.exe"
if (-not $SkipVenvSync) {
    if (-not (Test-Cli "uv")) {
        throw "uv is required to initialize optional/remote-mcp. Install uv first: https://docs.astral.sh/uv/"
    }
    & uv sync --directory $ModuleRoot
    if ($LASTEXITCODE -ne 0) {
        throw "uv sync failed with exit code $LASTEXITCODE"
    }
}
if (-not (Test-Path -LiteralPath $VenvPython)) {
    throw "Virtual environment Python not found at: $VenvPython"
}
Write-Host "  -> [OK] Python ready: $VenvPython" -ForegroundColor Green

# [2/5] Detect workspace and tunnel CLIs
Write-Host "`n[2/5] Configuring workspace root and public HTTPS tunnel..." -ForegroundColor Cyan
$hasFixedD = $false
try {
    $d = [System.IO.DriveInfo]::new("D:\")
    $hasFixedD = ($d.DriveType -eq [System.IO.DriveType]::Fixed) -and $d.IsReady
} catch {
    $hasFixedD = $false
}
$defaultWs = if ($hasFixedD) { "D:\_AI-Workspace" } else { Join-Path $HOME "_AI-Workspace" }

if ([string]::IsNullOrWhiteSpace($WorkspacePath)) {
    if ($NonInteractive) {
        $WorkspacePath = $defaultWs
    } else {
        $ansWs = Read-Host "Whitelisted workspace path (Enter for default: $defaultWs; never use drive root or HOME)"
        $WorkspacePath = if ([string]::IsNullOrWhiteSpace($ansWs)) { $defaultWs } else { $ansWs.Trim() }
    }
}
$WorkspacePath = [System.IO.Path]::GetFullPath($WorkspacePath).TrimEnd('\', '/')
if (-not (Test-Path -LiteralPath $WorkspacePath)) {
    New-Item -ItemType Directory -Force -Path $WorkspacePath | Out-Null
}
Write-Host "  -> Workspace root: $WorkspacePath" -ForegroundColor Green

$hasTailscale = Test-Cli "tailscale"
$hasCloudflared = Test-Cli "cloudflared"
Write-Host ("  -> Tunnel CLIs : tailscale={0}, cloudflared={1}" -f $hasTailscale, $hasCloudflared) -ForegroundColor Gray

if ([string]::IsNullOrWhiteSpace($PublicBaseUrl)) {
    if ($NonInteractive) {
        $PublicBaseUrl = "http://127.0.0.1:$Port"
    } else {
        Write-Host "  Examples:" -ForegroundColor DarkGray
        Write-Host "    Tailscale Funnel : https://your-pc.your-tailnet.ts.net" -ForegroundColor DarkGray
        Write-Host "    Cloudflare Tunnel: https://mcp.yourdomain.com" -ForegroundColor DarkGray
        $ansUrl = Read-Host "Public HTTPS base URL (Enter for local test http://127.0.0.1:$Port)"
        $PublicBaseUrl = if ([string]::IsNullOrWhiteSpace($ansUrl)) { "http://127.0.0.1:$Port" } else { $ansUrl.Trim().TrimEnd('/') }
    }
}
$PublicBaseUrl = $PublicBaseUrl.Trim().TrimEnd('/')
$parsedUri = [System.Uri]$PublicBaseUrl
$publicHost = $parsedUri.Host
$isPublicHttps = ($parsedUri.Scheme -eq "https")
Write-Host "  -> Public URL    : $PublicBaseUrl/mcp" -ForegroundColor Green

# [3/5] Master password hash & optional TOTP
Write-Host "`n[3/5] Configuring OAuth 2.1 master password (min 12 chars, scrypt N=2^17)..." -ForegroundColor Cyan
$passwordHash = ""
$plainPassword = $env:REMOTE_MCP_SETUP_PASSWORD

if (-not [string]::IsNullOrWhiteSpace($plainPassword)) {
    $passwordHash = ($plainPassword | & $VenvPython -m remote_mcp.cli hash-password --stdin)
    if ($LASTEXITCODE -ne 0) {
        throw "Failed to hash master password from REMOTE_MCP_SETUP_PASSWORD (must be >= 12 chars)."
    }
} elseif ($NonInteractive) {
    throw "In -NonInteractive mode, provide master password via env var REMOTE_MCP_SETUP_PASSWORD (min 12 chars)."
} else {
    $sec1 = Read-Host "Set master password for /login (min 12 chars, hidden)" -AsSecureString
    $sec2 = Read-Host "Confirm master password" -AsSecureString
    $p1 = ConvertFrom-SecureStringPlain $sec1
    $p2 = ConvertFrom-SecureStringPlain $sec2
    if ($p1 -ne $p2) {
        throw "Passwords did not match."
    }
    if ($p1.Length -lt 12) {
        throw "Master password must be at least 12 characters."
    }
    $passwordHash = ($p1 | & $VenvPython -m remote_mcp.cli hash-password --stdin)
    if ($LASTEXITCODE -ne 0) {
        throw "Failed to hash master password."
    }
}
$passwordHash = ($passwordHash | Out-String).Trim()

$totpSecret = ""
if ((-not $EnableTotp) -and (-not $NonInteractive)) {
    if ($isPublicHttps) {
        $ansTotp = Read-Host "Enable 6-digit TOTP authenticator 2FA (STRONGLY RECOMMENDED for public HTTPS)? [Y/n]"
        if (-not ($ansTotp -match '^(n|no)$')) {
            $EnableTotp = $true
        }
    } else {
        $ansTotp = Read-Host "Enable optional 6-digit TOTP authenticator 2FA? [y/N]"
        if ($ansTotp -match '^(y|yes)$') {
            $EnableTotp = $true
        }
    }
}
if ($EnableTotp) {
    $totpJson = (& $VenvPython -m remote_mcp.cli init-totp --account "owner") | Out-String
    if ($LASTEXITCODE -ne 0) {
        throw "Failed to generate TOTP secret."
    }
    $totpObj = $totpJson | ConvertFrom-Json
    $totpSecret = $totpObj.totp_secret
    Write-Host "  -> [IMPORTANT] Add this TOTP secret to your Authenticator app now (not shown again):" -ForegroundColor Yellow
    Write-Host "     Secret : $totpSecret" -ForegroundColor White
    Write-Host "     URI    : $($totpObj.otpauth_uri)" -ForegroundColor Gray
}

# [4/5] Feature flags & backup existing config
Write-Host "`n[4/5] Writing private runtime config..." -ForegroundColor Cyan
$hasEgo = Test-Cli "ego-browser"
if ((-not $EnableBrowser) -and $hasEgo -and (-not $NonInteractive)) {
    $ansBrowser = Read-Host "ego-browser detected. Enable fetch_web remote tool (requires explicit allowed_domains)? [y/N]"
    if ($ansBrowser -match '^(y|yes)$') {
        $EnableBrowser = $true
    }
}

$resolvedBrowserDomains = @()
foreach ($rawDom in $BrowserAllowedDomains) {
    foreach ($part in ($rawDom -split ',')) {
        $trimmed = $part.Trim().ToLower().TrimStart('.')
        if (-not [string]::IsNullOrWhiteSpace($trimmed)) {
            $resolvedBrowserDomains += $trimmed
        }
    }
}

if ($EnableBrowser -and $resolvedBrowserDomains.Count -eq 0) {
    if ($NonInteractive) {
        throw "When -EnableBrowser is set in -NonInteractive mode, pass -BrowserAllowedDomains (e.g. 'example.com,docs.python.org')."
    }
    $ansDomains = Read-Host "Enter comma-separated allowed domains for fetch_web (required, e.g. example.com,docs.python.org)"
    foreach ($part in ($ansDomains -split ',')) {
        $trimmed = $part.Trim().ToLower().TrimStart('.')
        if (-not [string]::IsNullOrWhiteSpace($trimmed)) {
            $resolvedBrowserDomains += $trimmed
        }
    }
    if ($resolvedBrowserDomains.Count -eq 0) {
        throw "enable_tier2_browser requires at least one valid domain in allowed_domains."
    }
}

if ((-not $EnableTier3SafeCmd) -and (-not $NonInteractive)) {
    Write-Host "  [WARNING] Tier 3 executes local preset commands under your Windows user account." -ForegroundColor Yellow
    Write-Host "            Only keep strictly read-only presets (e.g. git_status); never add code runners like pytest on rw roots." -ForegroundColor Yellow
    $ansTier3 = Read-Host "Enable Tier 3 read-only preset commands (default: OFF)? [y/N]"
    if ($ansTier3 -match '^(y|yes)$') {
        $EnableTier3SafeCmd = $true
    }
}

# Create private runtime directory and tighten SID-based NTFS ACL BEFORE writing secrets/config (R2-L2)
if (-not (Test-Path -LiteralPath $DataDir)) {
    New-Item -ItemType Directory -Force -Path $DataDir | Out-Null
}
try {
    $currentSid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    if ($currentSid) {
        & icacls.exe $DataDir /inheritance:r /grant:r "*${currentSid}:(OI)(CI)F" 2>$null | Out-Null
        if ($LASTEXITCODE -eq 0) {
            Write-Host "  -> [OK] Tightened NTFS ACL on $DataDir (current user SID only)." -ForegroundColor Green
        }
    }
} catch {}

if ((Test-Path -LiteralPath $ConfigPath -PathType Leaf) -and (-not $Force)) {
    if ($NonInteractive) {
        throw "Config already exists at '$ConfigPath'. Pass -Force to overwrite (old file will be backed up)."
    }
    $ansOv = Read-Host "Config already exists at '$ConfigPath'. Backup and overwrite? [Y/n]"
    if ($ansOv -match '^(n|no)$') {
        Write-Host "Aborted by user." -ForegroundColor Yellow
        exit 0
    }
}

if (Test-Path -LiteralPath $ConfigPath -PathType Leaf) {
    $bakDir = Join-Path $DataDir (".backups\" + (Get-Date -Format "yyyyMMdd-HHmmss"))
    New-Item -ItemType Directory -Force -Path $bakDir | Out-Null
    $bakFile = Join-Path $bakDir "config.json"
    Copy-Item -LiteralPath $ConfigPath -Destination $bakFile -Force
    Write-Host "  -> [BACKUP] Saved previous config to: $bakFile" -ForegroundColor DarkGray
}

$allowedHosts = @("127.0.0.1", "localhost")
if ($allowedHosts -notcontains $publicHost) {
    $allowedHosts += $publicHost
}

$cfgObj = [ordered]@{
    server = [ordered]@{
        host = "127.0.0.1"
        port = $Port
        public_base_url = $PublicBaseUrl
        mcp_path = "/mcp"
        allowed_hosts = $allowedHosts
    }
    storage = [ordered]@{
        data_dir = $DataDir
        audit_log_path = (Join-Path $DataDir "audit.jsonl")
        auth_db_path = (Join-Path $DataDir "oauth.db")
    }
    auth = [ordered]@{
        password_hash = $passwordHash
        totp_enabled = [bool]$EnableTotp
        totp_secret = $totpSecret
        access_token_ttl_seconds = 3600
        refresh_token_ttl_seconds = 2592000
        auth_code_ttl_seconds = 300
        max_login_failures = 5
        lockout_seconds = 900
        allow_dynamic_registration = $true
        max_registered_clients = 20
        dcr_unused_client_ttl_seconds = 1800
        dcr_rate_limit_per_hour = 15
        max_pending_auth = 100
        allowed_redirect_uri_prefixes = @(
            "https://oauth-redirect.googleusercontent.com/r/",
            "https://vertexaisearch.cloud.google.com/oauth-redirect"
        )
        static_clients = @()
    }
    roots = @(
        [ordered]@{
            id = "workspace"
            path = $WorkspacePath
            mode = "rw"
            allow_code_write = $false
            description = "Default fake-agent workspace (inbox/outbox/skills; manuals & code/scripts are write-protected)"
        }
    )
    security = [ordered]@{
        max_read_bytes = 65536
        max_search_results = 100
        max_write_bytes = 1048576
        max_backups_per_root = 50
        write_rate_limit_per_minute = 60
        extra_denied_globs = @()
        extra_denied_dir_names = @()
    }
    features = [ordered]@{
        enable_tier1_read = $true
        enable_tier2_write = $true
        enable_tier2_doc = $true
        enable_tier2_browser = [bool]$EnableBrowser
        enable_tier3_safe_cmd = [bool]$EnableTier3SafeCmd
    }
    doc_tools = [ordered]@{
        default_output_root = "workspace"
        default_output_rel_dir = "workspace\outbox"
        timeout_seconds = 60
    }
    browser_tools = [ordered]@{
        workspace_root_id = "workspace"
        tmp_rel_dir = "workspace\tmp-browser"
        timeout_seconds = 45
        max_text_chars = 30000
        max_url_length = 1024
        allowed_domains = $resolvedBrowserDomains
    }
    safe_commands = [ordered]@{
        timeout_seconds = 60
        max_output_bytes = 32768
        presets = [ordered]@{
            git_status = [ordered]@{
                argv = @("git", "status", "--short", "--branch")
                allowed_roots = @("workspace")
                allow_rel_path_arg = $false
                description = "Show concise git status (read-only)"
            }
            git_diff_stat = [ordered]@{
                argv = @("git", "diff", "--stat")
                allowed_roots = @("workspace")
                allow_rel_path_arg = $false
                description = "Show git diff summary (read-only)"
            }
        }
    }
}

$jsonText = $cfgObj | ConvertTo-Json -Depth 10
Write-Utf8NoBom $ConfigPath ($jsonText + "`r`n")
Write-Host "  -> [OK] Config written to: $ConfigPath" -ForegroundColor Green

# [5/5] Validate config
Write-Host "`n[5/5] Validating configuration..." -ForegroundColor Cyan
& $VenvPython -m remote_mcp.cli check-config --config $ConfigPath
if ($LASTEXITCODE -ne 0) {
    throw "Config validation failed."
}

Write-Host "`n============================================================" -ForegroundColor DarkCyan
Write-Host "  Remote MCP Setup Complete! Next steps:" -ForegroundColor Green
Write-Host "  1. Start local server : powershell -ExecutionPolicy Bypass -File .\scripts\start-remote.ps1"
Write-Host "  2. Start HTTPS tunnel :"
Write-Host "       - Tailscale  : tailscale funnel --bg $Port"
Write-Host "       - Cloudflare : cloudflared tunnel run gemini-remote-mcp"
Write-Host "  3. Bind in Gemini     : https://gemini.google.com/customize/connectors -> + Custom"
Write-Host "       Server URL       : $PublicBaseUrl/mcp"
Write-Host "  4. Lock DCR right after binding (RECOMMENDED, then restart server):"
Write-Host "       .\.venv\Scripts\python.exe -m remote_mcp.cli lock-registration"
Write-Host "       powershell -ExecutionPolicy Bypass -File .\scripts\stop-remote.ps1"
Write-Host "       powershell -ExecutionPolicy Bypass -File .\scripts\start-remote.ps1"
Write-Host "  5. Emergency stop     : powershell -ExecutionPolicy Bypass -File .\scripts\stop-remote.ps1 -StopTunnel -RevokeAllTokens"
Write-Host "============================================================`n" -ForegroundColor DarkCyan
