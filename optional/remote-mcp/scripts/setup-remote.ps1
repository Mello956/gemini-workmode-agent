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

function Invoke-HashPasswordStdin([string]$Plain) {
    $prevOutEnc = $OutputEncoding
    $prevPyUtf8 = $env:PYTHONUTF8
    try {
        $OutputEncoding = $Utf8NoBom
        $env:PYTHONUTF8 = "1"
        $hashed = ($Plain | & $VenvPython -m remote_mcp.cli hash-password --stdin)
        if ($LASTEXITCODE -ne 0) {
            throw "Failed to hash master password (must be >= 12 chars)."
        }
        return ($hashed | Out-String).Trim()
    } finally {
        $OutputEncoding = $prevOutEnc
        if ($null -eq $prevPyUtf8) {
            Remove-Item Env:PYTHONUTF8 -ErrorAction SilentlyContinue
        } else {
            $env:PYTHONUTF8 = $prevPyUtf8
        }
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
    $passwordHash = Invoke-HashPasswordStdin -Plain $plainPassword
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
    $passwordHash = Invoke-HashPasswordStdin -Plain $p1
}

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

$hasExplicitProfile = $PSBoundParameters.ContainsKey("Profile")
if ((-not $hasExplicitProfile) -and (-not $EnableTier3SafeCmd) -and (-not $NonInteractive)) {
    Write-Host "`n  Select usage purpose:" -ForegroundColor Cyan
    Write-Host "    1) Files & Docs only (safest default)" -ForegroundColor White
    Write-Host "    2) Files & Docs + reviewed read-only scripts (creates sibling _AI-Scripts)" -ForegroundColor White
    $ansProf = Read-Host "  Choose [1/2] (Enter for 1)"
    if ($ansProf.Trim() -eq "2") {
        $Profile = "script"
    } else {
        $Profile = "file"
    }
} elseif ((-not $hasExplicitProfile) -and $EnableTier3SafeCmd) {
    $Profile = "script"
}

if ($Profile -eq "python-advanced" -and (-not $ConfirmAdvanced)) {
    if ($NonInteractive) {
        throw "Profile 'python-advanced' (1B) requires -ConfirmAdvanced in -NonInteractive mode."
    }
    Write-Host "  [HIGH RISK] 'python-advanced' (1B) allows remote execution of writable workspace Python scripts." -ForegroundColor Red
    $typed = Read-Host "  Type ENABLE-1B to confirm you accept this risk"
    if ($typed.Trim() -ne "ENABLE-1B") {
        throw "Confirmation phrase mismatch. Aborting 'python-advanced' setup."
    }
    $ConfirmAdvanced = $true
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

$cfgObj = [ordered]@{
    server = [ordered]@{
        host = "127.0.0.1"
        port = $Port
        public_base_url = $PublicBaseUrl
    }
    auth = [ordered]@{
        password_hash = $passwordHash
        totp_enabled = [bool]$EnableTotp
        totp_secret = $totpSecret
        allow_dynamic_registration = $true
    }
    roots = @(
        [ordered]@{
            id = "workspace"
            path = $WorkspacePath
            mode = "rw"
            allow_code_write = $false
            description = "Default fake-agent workspace (manuals & code/scripts are write-protected)"
        }
    )
    features = [ordered]@{
        enable_tier1_read = $true
        enable_tier2_write = $true
        enable_tier2_doc = $true
        enable_tier2_browser = [bool]$EnableBrowser
        enable_tier3_safe_cmd = [bool]$EnableTier3SafeCmd
    }
}
if ($EnableBrowser) {
    $cfgObj["browser_tools"] = [ordered]@{
        allowed_domains = $resolvedBrowserDomains
    }
}

$jsonText = $cfgObj | ConvertTo-Json -Depth 10
Write-Utf8NoBom $ConfigPath ($jsonText + "`r`n")

$profArgs = @("-m", "remote_mcp.cli", "apply-profile", "--config", $ConfigPath, "--profile", $Profile, "--workspace", $WorkspacePath, "--python-exe", $VenvPython)
if (-not [string]::IsNullOrWhiteSpace($ScriptsPath)) { $profArgs += @("--scripts-dir", $ScriptsPath) }
if ($ConfirmAdvanced) { $profArgs += "--confirm-advanced" }
& $VenvPython @profArgs | Out-Null
if ($LASTEXITCODE -ne 0) {
    throw "Failed to apply profile '$Profile' to config.json."
}
Write-Host "  -> [OK] Config written to: $ConfigPath (profile=$Profile)" -ForegroundColor Green

if ($EnableTotp) {
    & $VenvPython -m remote_mcp.cli migrate-secrets --config $ConfigPath | Out-Null
    if ($LASTEXITCODE -ne 0) {
        throw "Failed to migrate TOTP secret out of config.json."
    }
    Write-Host "  -> [OK] Migrated TOTP secret out of config.json into keyring (or totp.secret fallback)." -ForegroundColor Green
}

# [5/5] Validate config
Write-Host "`n[5/5] Validating configuration..." -ForegroundColor Cyan
& $VenvPython -m remote_mcp.cli check-config --config $ConfigPath
if ($LASTEXITCODE -ne 0) {
    throw "Config validation failed."
}

Write-Host "`n============================================================" -ForegroundColor DarkCyan
Write-Host "  Remote MCP Setup Complete! Next steps:" -ForegroundColor Green
Write-Host "  1. Start local server : .\remote.ps1 start"
Write-Host "  2. Start HTTPS tunnel :"
Write-Host "       - Tailscale  : tailscale funnel --bg $Port"
Write-Host "       - Cloudflare : cloudflared tunnel run gemini-remote-mcp"
Write-Host "  3. Bind in Gemini     : https://gemini.google.com/customize/connectors -> + Custom"
Write-Host "       Server URL       : $PublicBaseUrl/mcp"
Write-Host "  4. Lock DCR after bind: .\remote.ps1 lock   (auto-restarts running server)"
Write-Host "  5. Emergency stop     : .\remote.ps1 stop -StopTunnel -RevokeAllTokens"
Write-Host "============================================================`n" -ForegroundColor DarkCyan
