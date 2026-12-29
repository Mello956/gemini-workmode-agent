<#
.SYNOPSIS
    gemini-workmode-agent (fake-agent) Windows Installer
.DESCRIPTION
    Deploys a safe, TOS-compliant local Agent workspace for official Gemini Desktop Work Mode
    and other local-file AI clients (Claude Desktop, ChatGPT Desktop, AGENTS.md-compatible clients).
    NOTE: Kept pure ASCII in script source so Windows PowerShell 5.1 never hits codepage parse bugs;
    all template rendering uses explicit UTF-8 (no BOM).
#>

[CmdletBinding()]
param(
    [string]$TargetPath = "",
    [switch]$IncludeClaude,
    [ValidateSet("auto", "zh", "en")]
    [string]$PromptLang = "auto",
    [switch]$NoPin,
    [switch]$NoClipboard,
    [switch]$NonInteractive,
    [switch]$Force
)

$ErrorActionPreference = "Stop"
$Utf8NoBom = New-Object System.Text.UTF8Encoding($false)
$RepoRoot = Split-Path -Parent $MyInvocation.MyCommand.Definition

function Write-Step([string]$Step, [string]$Message) {
    Write-Host "`n[$Step] $Message" -ForegroundColor Cyan
}

function Read-Utf8File([string]$Path) {
    return [System.IO.File]::ReadAllText($Path, [System.Text.Encoding]::UTF8)
}

function Write-Utf8File([string]$Path, [string]$Content) {
    $parent = Split-Path -Parent $Path
    if (-not (Test-Path -LiteralPath $parent)) {
        New-Item -ItemType Directory -Force -Path $parent | Out-Null
    }
    [System.IO.File]::WriteAllText($Path, $Content, $Utf8NoBom)
}

function Test-CliTool([string]$Name) {
    try {
        $cmd = Get-Command $Name -ErrorAction SilentlyContinue
        return ($null -ne $cmd)
    } catch {
        return $false
    }
}

Write-Host "============================================================" -ForegroundColor DarkCyan
Write-Host "  gemini-workmode-agent (fake-agent) - Windows Setup" -ForegroundColor White
Write-Host "  Safe Local Agent Workspace for Official AI Desktop Clients" -ForegroundColor Gray
Write-Host "============================================================" -ForegroundColor DarkCyan

# ------------------------------------------------------------
# [1/6] Determine Target Workspace Path
# ------------------------------------------------------------
Write-Step "1/6" "Configuring target workspace directory..."

$defaultDrive = if (Test-Path -LiteralPath "D:\") { "D:\" } else { Join-Path $HOME "" }
$defaultTarget = Join-Path $defaultDrive "_AI-Workspace"

if ([string]::IsNullOrWhiteSpace($TargetPath)) {
    if ($NonInteractive) {
        $TargetPath = $defaultTarget
    } else {
        $inputPath = Read-Host "Target workspace path (Press Enter for default: $defaultTarget)"
        $TargetPath = if ([string]::IsNullOrWhiteSpace($inputPath)) { $defaultTarget } else { $inputPath.Trim() }
    }
}

$TargetPath = [System.IO.Path]::GetFullPath($TargetPath).TrimEnd('\', '/')
$TargetPathPosix = $TargetPath -replace '\\', '/'
Write-Host "  -> Target Path : $TargetPath" -ForegroundColor Green

if ((-not $IncludeClaude) -and (-not $NonInteractive)) {
    $ansClaude = Read-Host "Also generate CLAUDE.md alongside GEMINI.md and AGENTS.md? [y/N]"
    if ($ansClaude -match '^(y|yes)$') {
        $IncludeClaude = $true
    }
}

# Check overwrite safety if GEMINI.md already exists
$existingEntry = Join-Path $TargetPath "GEMINI.md"
if ((Test-Path -LiteralPath $existingEntry) -and (-not $Force) -and (-not $NonInteractive)) {
    $ansOverwrite = Read-Host "Existing manuals found in $TargetPath. Update manuals (inbox/outbox files will NOT be touched)? [Y/n]"
    if ($ansOverwrite -match '^(n|no)$') {
        Write-Host "Aborted by user. No files were changed." -ForegroundColor Yellow
        exit 0
    }
}

# ------------------------------------------------------------
# [2/6] Scan Local CLI Toolchain
# ------------------------------------------------------------
Write-Step "2/6" "Scanning installed local CLI tools..."

$toolGroups = [ordered]@{
    "Runtime & Package" = @("uv", "python", "pnpm", "node", "npm", "deno")
    "Search, Git & Data"= @("git", "gh", "rg", "fd", "bat", "jq", "sqlite3")
    "Docs & Office"     = @("pandoc", "pdftotext", "pdftoppm", "soffice", "typst", "tesseract")
    "Media & Archive"   = @("ffmpeg", "magick", "7z", "yt-dlp", "aria2c")
}

$detectedLines = New-Object System.Collections.Generic.List[string]
$totalFound = 0

foreach ($groupName in $toolGroups.Keys) {
    $foundInGroup = @()
    foreach ($t in $toolGroups[$groupName]) {
        if (Test-CliTool $t) {
            $foundInGroup += "``$t``"
            $totalFound++
        }
    }
    if ($foundInGroup.Count -gt 0) {
        $joined = $foundInGroup -join ", "
        $detectedLines.Add("  - **${groupName}**: $joined")
        Write-Host ("  -> {0,-19}: {1}" -f $groupName, ($foundInGroup -replace '`','' -join ', ')) -ForegroundColor Gray
    }
}

if ($totalFound -eq 0) {
    $detectedToolsSection = "  - (Standard Windows PowerShell built-in cmdlets only; install `uv`, `pnpm`, `rg`, `fd`, or `pandoc` anytime and re-run `install.ps1` to refresh)"
    Write-Host "  -> No optional third-party CLIs detected (PowerShell built-ins remain available)." -ForegroundColor DarkYellow
} else {
    $detectedToolsSection = ($detectedLines -join "`r`n")
}

# ------------------------------------------------------------
# [3/6] Detect ego-browser (Optional Browser Agent Module)
# ------------------------------------------------------------
Write-Step "3/6" "Checking optional browser automation engine (ego-browser)..."

$hasEgoCli = Test-CliTool "ego-browser"
$egoMcpPath = Join-Path $env:USERPROFILE ".local\share\ego\active_version_dir\ego-browser-mcp.exe"
$hasEgoMcp = Test-Path -LiteralPath $egoMcpPath

if ($hasEgoCli) {
    Write-Host "  -> [OK] ego-browser CLI detected! Enabling browser-agent skill." -ForegroundColor Green
    if ($hasEgoMcp) {
        Write-Host "  -> [OK] ego-browser stdio MCP binary found: $egoMcpPath" -ForegroundColor Green
    }
    $detectedToolsSection += "`r`n  - **Browser Agent**: ``ego-browser`` (enabled via ``skills/browser-agent.md``)"
    $browserSkillSection = "   - Web browsing, JS-rendered pages & logged-in site automation -> ``skills/browser-agent.md``"
} else {
    Write-Host ""
    Write-Host "  +-----------------------------------------------------------------------+" -ForegroundColor Yellow
    Write-Host "  | [REMINDER] ego-browser was NOT detected on this machine.              |" -ForegroundColor Yellow
    Write-Host "  | Without ego-browser, browser Agent capabilities (reading dynamic JS   |" -ForegroundColor Yellow
    Write-Host "  | pages, UI interaction, and reusing logged-in sessions) are LIMITED.   |" -ForegroundColor Yellow
    Write-Host "  | Core file, code, and document skills still work normally.             |" -ForegroundColor Yellow
    Write-Host "  | You can install ego-browser later and re-run .\install.ps1 anytime.   |" -ForegroundColor Yellow
    Write-Host "  +-----------------------------------------------------------------------+" -ForegroundColor Yellow
    Write-Host ""
    $browserSkillSection = "   - *(Browser automation currently unavailable: ``ego-browser`` not detected during setup. Do NOT invoke ``ego-browser`` CLI unless the user installs it and re-runs setup.)*"
}

# ------------------------------------------------------------
# [4/6] Render Templates (UTF-8 without BOM, Non-destructive)
# ------------------------------------------------------------
Write-Step "4/6" "Rendering workspace manuals and skills (UTF-8 no BOM)..."

# Ensure workspace folders exist without deleting existing user files
foreach ($sub in @("skills", "workspace\inbox", "workspace\outbox", "workspace\tmp-browser")) {
    $dirPath = Join-Path $TargetPath $sub
    if (-not (Test-Path -LiteralPath $dirPath)) {
        New-Item -ItemType Directory -Force -Path $dirPath | Out-Null
    }
}

function Expand-Template([string]$RelTemplatePath) {
    $fullTpl = Join-Path $RepoRoot $RelTemplatePath
    $raw = Read-Utf8File $fullTpl
    $rendered = $raw.Replace("{{WORKSPACE_PATH}}", $TargetPath)
    $rendered = $rendered.Replace("{{WORKSPACE_PATH_POSIX}}", $TargetPathPosix)
    $rendered = $rendered.Replace("{{DETECTED_TOOLS_SECTION}}", $detectedToolsSection)
    $rendered = $rendered.Replace("{{BROWSER_SKILL_SECTION}}", $browserSkillSection)
    return $rendered
}

# Core entry manuals (multi-client compatibility)
$coreContent = Expand-Template "templates\AGENT_CORE.md.tpl"
$entryFiles = @("GEMINI.md", "AGENTS.md")
if ($IncludeClaude) {
    $entryFiles += "CLAUDE.md"
}
foreach ($ef in $entryFiles) {
    $dest = Join-Path $TargetPath $ef
    Write-Utf8File $dest $coreContent
    Write-Host "  -> Wrote $dest" -ForegroundColor Gray
}

# Utility script & workspace readme
Write-Utf8File (Join-Path $TargetPath "clean-tmp.ps1") (Expand-Template "templates\clean-tmp.ps1.tpl")
Write-Utf8File (Join-Path $TargetPath "workspace\README.md") (Expand-Template "templates\workspace\README.md")

# Core skills
$skillMaps = @{
    "templates\skills\code-dev.md.tpl"         = "skills\code-dev.md"
    "templates\skills\doc-office.md.tpl"       = "skills\doc-office.md"
    "templates\skills\plan-and-execute.md.tpl" = "skills\plan-and-execute.md"
}
if ($hasEgoCli) {
    $skillMaps["templates\skills\browser-agent.md.tpl"] = "skills\browser-agent.md"
}

foreach ($tplKey in $skillMaps.Keys) {
    $destSkill = Join-Path $TargetPath $skillMaps[$tplKey]
    Write-Utf8File $destSkill (Expand-Template $tplKey)
    Write-Host "  -> Wrote $destSkill" -ForegroundColor Gray
}

# ------------------------------------------------------------
# [5/6] Pin Workspace to Windows Quick Access (Optional)
# ------------------------------------------------------------
Write-Step "5/6" "Windows Quick Access shortcut..."

$doPin = (-not $NoPin)
if ($doPin -and (-not $NonInteractive)) {
    $ansPin = Read-Host "Pin '$TargetPath' to Windows Explorer Quick Access for 1-click folder selection? [Y/n]"
    if ($ansPin -match '^(n|no)$') {
        $doPin = $false
    }
}

if ($doPin) {
    try {
        $shell = New-Object -ComObject Shell.Application
        $folderObj = $shell.Namespace($TargetPath)
        if ($null -ne $folderObj) {
            $folderObj.Self.InvokeVerb("pintohome")
            Write-Host "  -> [OK] Pinned to Windows Quick Access (drag it to the top slot in Explorer if desired)." -ForegroundColor Green
        } else {
            Write-Host "  -> [SKIP] Shell Namespace unavailable in current session." -ForegroundColor DarkYellow
        }
    } catch {
        Write-Host "  -> [SKIP] Could not pin to Quick Access: $($_.Exception.Message)" -ForegroundColor DarkYellow
    }
} else {
    Write-Host "  -> Skipped pinning to Quick Access." -ForegroundColor Gray
}

# ------------------------------------------------------------
# [6/6] Render Launch Prompt & Copy to Clipboard
# ------------------------------------------------------------
Write-Step "6/6" "Preparing global launch instruction (@fake-agent)..."

$resolvedLang = $PromptLang
if ($resolvedLang -eq "auto") {
    $uiCulture = (Get-UICulture).Name
    $resolvedLang = if ($uiCulture -like "zh*") { "zh" } else { "en" }
}

$promptTplRel = if ($resolvedLang -eq "zh") { "prompts\launch-prompt.zh.txt" } else { "prompts\launch-prompt.en.txt" }
$launchPrompt = (Expand-Template $promptTplRel).Trim()
$savedPromptFile = Join-Path $TargetPath "LAUNCH_PROMPT.txt"
Write-Utf8File $savedPromptFile ($launchPrompt + "`r`n")

if (-not $NoClipboard) {
    try {
        Set-Clipboard -Value $launchPrompt
        Write-Host "  -> [OK] Launch prompt ($resolvedLang) copied to Windows Clipboard!" -ForegroundColor Green
    } catch {
        Write-Host "  -> [INFO] Could not copy to clipboard automatically. Read it from: $savedPromptFile" -ForegroundColor DarkYellow
    }
}
Write-Host "  -> Also saved a local copy at: $savedPromptFile" -ForegroundColor Gray

Write-Host "`n============================================================" -ForegroundColor DarkCyan
Write-Host "  Setup Complete! Final 2 steps in your AI Desktop Client:" -ForegroundColor Green
Write-Host "============================================================" -ForegroundColor DarkCyan
Write-Host "  1. Paste (Ctrl+V) the copied launch prompt into Gemini Custom"
Write-Host "     Instructions ('Saved info') OR save it as '@fake-agent'."
Write-Host "  2. In Work Mode, authorize/select folder: $TargetPath"
Write-Host "     (Drop daily files into '$TargetPath\workspace\inbox')."
Write-Host "============================================================`n" -ForegroundColor DarkCyan
