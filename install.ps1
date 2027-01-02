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
    [ValidateSet("gemini-desktop", "claude-desktop", "codex")]
    [string]$Profile = "gemini-desktop",
    [switch]$InitBaseVenv,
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

function Resolve-LinkTargetPath([string]$LinkPath, [object]$RawTarget) {
    $targetStr = if ($RawTarget -is [System.Array]) { [string]$RawTarget[0] } else { [string]$RawTarget }
    if ([string]::IsNullOrWhiteSpace($targetStr)) {
        return $null
    }
    if ($targetStr.StartsWith('\??\')) {
        $targetStr = $targetStr.Substring(4)
    } elseif ($targetStr.StartsWith('\\?\')) {
        $targetStr = $targetStr.Substring(4)
    }
    if (-not [System.IO.Path]::IsPathRooted($targetStr)) {
        $parentDir = Split-Path -Parent $LinkPath
        $targetStr = Join-Path $parentDir $targetStr
    }
    return [System.IO.Path]::GetFullPath($targetStr)
}

function Test-PathUnderDirectory([string]$CandidatePath, [string]$BaseDirectory, [int]$Depth = 0) {
    if ($Depth -gt 8) {
        return $false
    }
    $fullCandidate = [System.IO.Path]::GetFullPath($CandidatePath)
    $fullBaseTrim = [System.IO.Path]::GetFullPath($BaseDirectory).TrimEnd('\', '/')
    $fullBase = $fullBaseTrim + [System.IO.Path]::DirectorySeparatorChar
    if (-not $fullCandidate.StartsWith($fullBase, [System.StringComparison]::OrdinalIgnoreCase)) {
        return $false
    }

    # Walk existing ancestors from candidate up to BaseDirectory.
    # Only treat LinkType SymbolicLink/Junction as links so OneDrive cloud placeholders
    # (which carry ReparsePoint attribute but empty LinkType) are not false-flagged.
    $probe = $fullCandidate
    while ($probe -and ($probe.Length -gt $fullBaseTrim.Length)) {
        if (Test-Path -LiteralPath $probe) {
            $item = Get-Item -LiteralPath $probe -Force -ErrorAction SilentlyContinue
            if ($null -ne $item) {
                $linkType = $item.LinkType
                if ($linkType -eq "SymbolicLink" -or $linkType -eq "Junction") {
                    $resolvedTarget = Resolve-LinkTargetPath -LinkPath $probe -RawTarget $item.Target
                    if ([string]::IsNullOrWhiteSpace($resolvedTarget)) {
                        return $false
                    }
                    $rem = $fullCandidate.Substring($probe.Length).TrimStart('\', '/')
                    $effectiveTarget = if ([string]::IsNullOrWhiteSpace($rem)) { $resolvedTarget } else { Join-Path $resolvedTarget $rem }
                    if (-not (Test-PathUnderDirectory -CandidatePath $effectiveTarget -BaseDirectory $BaseDirectory -Depth ($Depth + 1))) {
                        return $false
                    }
                }
            }
        }
        $parent = Split-Path -Parent $probe
        if ([string]::IsNullOrWhiteSpace($parent) -or $parent -eq $probe) {
            break
        }
        $probe = $parent
    }
    return $true
}

function Resolve-UniqueBackupRoot([string]$WorkspacePath) {
    $backupsBase = Join-Path $WorkspacePath ".backups"
    $stamp = Get-Date -Format "yyyyMMdd-HHmmss"
    $candidate = Join-Path $backupsBase $stamp
    if (-not (Test-Path -LiteralPath $candidate)) {
        return $candidate
    }
    $seq = 1
    while ($true) {
        $suffix = "{0:D2}" -f $seq
        $candidate = Join-Path $backupsBase ("{0}-{1}" -f $stamp, $suffix)
        if (-not (Test-Path -LiteralPath $candidate)) {
            return $candidate
        }
        $seq++
    }
}

function Backup-ManagedFile([string]$Path, [string]$RelativePath) {
    $backupDest = Join-Path $script:BackupRoot $RelativePath
    if (-not (Test-PathUnderDirectory -CandidatePath $backupDest -BaseDirectory $script:BackupRoot)) {
        throw "Backup path escapes backup root directory: '$RelativePath' -> '$backupDest'"
    }

    if (-not $script:BackupDirInitialized) {
        if (Test-Path -LiteralPath $script:BackupRoot -PathType Leaf) {
            throw "Cannot create backup directory because a file exists at: '$($script:BackupRoot)'"
        }
        if (-not (Test-Path -LiteralPath $script:BackupRoot)) {
            New-Item -ItemType Directory -Force -Path $script:BackupRoot -ErrorAction Stop | Out-Null
        }
        if (-not (Test-Path -LiteralPath $script:BackupRoot -PathType Container)) {
            throw "Backup directory verification failed: '$($script:BackupRoot)'"
        }
        $script:BackupDirInitialized = $true
    }

    $backupParent = Split-Path -Parent $backupDest
    if (Test-Path -LiteralPath $backupParent -PathType Leaf) {
        throw "Cannot create backup subdirectory because a file exists at: '$backupParent'"
    }
    if (-not (Test-Path -LiteralPath $backupParent)) {
        New-Item -ItemType Directory -Force -Path $backupParent -ErrorAction Stop | Out-Null
    }
    if (-not (Test-Path -LiteralPath $backupParent -PathType Container)) {
        throw "Backup subdirectory verification failed: '$backupParent'"
    }

    Copy-Item -LiteralPath $Path -Destination $backupDest -Force -ErrorAction Stop
    if (-not (Test-Path -LiteralPath $backupDest -PathType Leaf)) {
        throw "Backup copy verification failed for '$Path' -> '$backupDest'"
    }
    $script:BackedUpFiles.Add([PSCustomObject]@{
        RelativePath = $RelativePath
        BackupPath   = $backupDest
    })
    Write-Host "  -> [BACKUP] $RelativePath -> $backupDest" -ForegroundColor DarkGray
}

function Write-ManagedFile([string]$Path, [string]$Content, [string]$RelativePath) {
    if ([string]::IsNullOrWhiteSpace($RelativePath) -or [System.IO.Path]::IsPathRooted($RelativePath)) {
        throw "Invalid relative path for managed file: '$RelativePath'"
    }
    if (-not (Test-PathUnderDirectory -CandidatePath $Path -BaseDirectory $TargetPath)) {
        throw "Refusing to write outside workspace boundary: '$Path'"
    }
    if (Test-Path -LiteralPath $Path -PathType Container) {
        throw "Target path is a directory, not a file: '$Path'"
    }

    if (Test-Path -LiteralPath $Path -PathType Leaf) {
        if ($NonInteractive -and (-not $Force)) {
            Write-Host "  -> [SKIP] $Path (already exists; pass -Force to overwrite)" -ForegroundColor DarkYellow
            return $false
        }

        Backup-ManagedFile -Path $Path -RelativePath $RelativePath
    }

    try {
        Write-Utf8File $Path $Content
        $script:ModifiedFiles.Add($RelativePath)
        Write-Host "  -> Wrote $Path" -ForegroundColor Gray
        return $true
    } catch {
        Write-Host "  -> [ERROR] Failed to write '$RelativePath' ($Path): $($_.Exception.Message)" -ForegroundColor Red
        if ($script:ModifiedFiles.Count -gt 0) {
            Write-Host "  -> [TRACE] Already updated before failure: $($script:ModifiedFiles -join ', ')" -ForegroundColor Yellow
        }
        if ($script:BackedUpFiles.Count -gt 0) {
            Write-Host "  -> [TRACE] Backups saved under: $($script:BackupRoot)" -ForegroundColor Yellow
        }
        throw
    }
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

$hasFixedD = $false
try {
    $dDrive = [System.IO.DriveInfo]::new("D:\")
    $hasFixedD = ($dDrive.DriveType -eq [System.IO.DriveType]::Fixed) -and $dDrive.IsReady
} catch {
    $hasFixedD = $false
}
$defaultDrive = if ($hasFixedD) { "D:\" } else { Join-Path $HOME "" }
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
    $detectedToolsSection = '  - (Standard Windows PowerShell built-in cmdlets only; install `uv`, `pnpm`, `rg`, `fd`, or `pandoc` anytime and re-run `install.ps1` to refresh)'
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
foreach ($sub in @("skills", "workspace\inbox", "workspace\outbox", "workspace\tmp-browser", "workspace\tmp-tasks")) {
    $dirPath = Join-Path $TargetPath $sub
    if (-not (Test-PathUnderDirectory -CandidatePath $dirPath -BaseDirectory $TargetPath)) {
        throw "Refusing to use directory outside workspace boundary: '$dirPath'"
    }
    if (-not (Test-Path -LiteralPath $dirPath)) {
        New-Item -ItemType Directory -Force -Path $dirPath | Out-Null
    }
}

function Read-ClientProfileContent([string]$ProfileName) {
    $profileTplRel = "templates\profiles\$ProfileName.md"
    $profileFull = Join-Path $RepoRoot $profileTplRel
    if (-not (Test-Path -LiteralPath $profileFull -PathType Leaf)) {
        throw "Client profile template not found: '$profileFull'"
    }
    $content = (Read-Utf8File $profileFull).Trim()
    $content = $content.Replace("{{WORKSPACE_PATH}}", $TargetPath)
    $content = $content.Replace("{{WORKSPACE_PATH_POSIX}}", $TargetPathPosix)
    return $content
}

$hasExplicitProfile = $PSBoundParameters.ContainsKey("Profile")
$defaultClientProfileSection = Read-ClientProfileContent -ProfileName $Profile

function Expand-Template([string]$RelTemplatePath, [string]$ClientProfileContent = "") {
    $fullTpl = Join-Path $RepoRoot $RelTemplatePath
    $raw = Read-Utf8File $fullTpl
    $profileBlock = if ($ClientProfileContent -ne "") { $ClientProfileContent } else { $defaultClientProfileSection }
    $rendered = $raw.Replace("{{WORKSPACE_PATH}}", $TargetPath)
    $rendered = $rendered.Replace("{{WORKSPACE_PATH_POSIX}}", $TargetPathPosix)
    $rendered = $rendered.Replace("{{DETECTED_TOOLS_SECTION}}", $detectedToolsSection)
    $rendered = $rendered.Replace("{{BROWSER_SKILL_SECTION}}", $browserSkillSection)
    $rendered = $rendered.Replace("{{CLIENT_PROFILE_SECTION}}", $profileBlock)
    return $rendered
}

# Backup state (unique directory per run; created lazily only when overwriting an existing file)
$script:BackupRoot = Resolve-UniqueBackupRoot -WorkspacePath $TargetPath
$script:BackupDirInitialized = $false
$script:BackedUpFiles = New-Object System.Collections.Generic.List[object]
$script:ModifiedFiles = New-Object System.Collections.Generic.List[string]

# Core entry manuals (auto-map per entry file unless -Profile was explicitly specified)
$entryProfileMap = [ordered]@{
    "GEMINI.md" = "gemini-desktop"
    "AGENTS.md" = "codex"
}
if ($IncludeClaude) {
    $entryProfileMap["CLAUDE.md"] = "claude-desktop"
}
foreach ($ef in $entryProfileMap.Keys) {
    $entryProfileName = if ($hasExplicitProfile) { $Profile } else { $entryProfileMap[$ef] }
    $entryProfileContent = Read-ClientProfileContent -ProfileName $entryProfileName
    $coreContent = Expand-Template -RelTemplatePath "templates\core\AGENT_CORE.md.tpl" -ClientProfileContent $entryProfileContent
    $dest = Join-Path $TargetPath $ef
    [void](Write-ManagedFile -Path $dest -Content $coreContent -RelativePath $ef)
}

# Utility script & workspace readme
[void](Write-ManagedFile -Path (Join-Path $TargetPath "clean-tmp.ps1") -Content (Expand-Template "templates\clean-tmp.ps1.tpl") -RelativePath "clean-tmp.ps1")
[void](Write-ManagedFile -Path (Join-Path $TargetPath "workspace\README.md") -Content (Expand-Template "templates\workspace\README.md") -RelativePath "workspace\README.md")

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
    $relSkill = $skillMaps[$tplKey]
    $destSkill = Join-Path $TargetPath $relSkill
    [void](Write-ManagedFile -Path $destSkill -Content (Expand-Template $tplKey) -RelativePath $relSkill)
}

if ($Force -and (-not $hasEgoCli)) {
    $staleBrowserRel = "skills\browser-agent.md"
    $staleBrowserPath = Join-Path $TargetPath $staleBrowserRel
    if ((Test-Path -LiteralPath $staleBrowserPath -PathType Leaf) -and (Test-PathUnderDirectory -CandidatePath $staleBrowserPath -BaseDirectory $TargetPath)) {
        Backup-ManagedFile -Path $staleBrowserPath -RelativePath $staleBrowserRel
        Remove-Item -LiteralPath $staleBrowserPath -Force -ErrorAction Stop
        Write-Host "  -> [CLEAN] Removed stale $staleBrowserRel (ego-browser not detected)" -ForegroundColor DarkYellow
    }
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
[void](Write-ManagedFile -Path $savedPromptFile -Content ($launchPrompt + "`r`n") -RelativePath "LAUNCH_PROMPT.txt")

if (-not $NoClipboard) {
    try {
        Set-Clipboard -Value $launchPrompt
        Write-Host "  -> [OK] Launch prompt ($resolvedLang) copied to Windows Clipboard!" -ForegroundColor Green
    } catch {
        Write-Host "  -> [INFO] Could not copy to clipboard automatically. Read it from: $savedPromptFile" -ForegroundColor DarkYellow
    }
}
Write-Host "  -> Also saved a local copy at: $savedPromptFile" -ForegroundColor Gray

if ($InitBaseVenv) {
    Write-Host "`n[OPT] Initializing pinned offline base .venv via uv.lock..." -ForegroundColor Cyan
    $baseVenvProject = Join-Path $RepoRoot "templates\base-venv"
    $baseVenvLock = Join-Path $baseVenvProject "uv.lock"
    if (-not (Test-CliTool "uv")) {
        throw "Cannot run -InitBaseVenv because 'uv' CLI was not found in PATH."
    }
    if (-not (Test-Path -LiteralPath $baseVenvLock -PathType Leaf)) {
        throw "Pinned lockfile not found: '$baseVenvLock'"
    }
    $venvDir = Join-Path $TargetPath ".venv"
    if (-not (Test-PathUnderDirectory -CandidatePath $venvDir -BaseDirectory $TargetPath)) {
        throw "Refusing to initialize .venv outside workspace boundary: '$venvDir'"
    }
    $prevUvEnv = $env:UV_PROJECT_ENVIRONMENT
    try {
        $env:UV_PROJECT_ENVIRONMENT = $venvDir
        & uv sync --frozen --no-dev --project $baseVenvProject
        if ($LASTEXITCODE -ne 0) {
            throw "uv sync --frozen failed with exit code $LASTEXITCODE"
        }
        Write-Host "  -> [OK] Base .venv initialized from pinned uv.lock at: $venvDir" -ForegroundColor Green
    } finally {
        if ($null -eq $prevUvEnv) {
            Remove-Item Env:UV_PROJECT_ENVIRONMENT -ErrorAction SilentlyContinue
        } else {
            $env:UV_PROJECT_ENVIRONMENT = $prevUvEnv
        }
    }
}

Write-Host "`n============================================================" -ForegroundColor DarkCyan
Write-Host "  Setup Complete! Final 2 steps in your AI Desktop Client:" -ForegroundColor Green
Write-Host "============================================================" -ForegroundColor DarkCyan
Write-Host "  1. Paste (Ctrl+V) the copied launch prompt into Gemini Custom"
Write-Host "     Instructions ('Saved info') OR save it as '@fake-agent'."
Write-Host "  2. In Work Mode, authorize/select folder: $TargetPath"
Write-Host "     (Drop daily files into '$TargetPath\workspace\inbox')."
if (-not (Test-Path -LiteralPath (Join-Path $TargetPath ".venv\Scripts\python.exe"))) {
    Write-Host "  Tip: Run '.\install.ps1 -InitBaseVenv' (with uv) to pre-build offline .venv & cut network prompts." -ForegroundColor Gray
}
Write-Host "============================================================`n" -ForegroundColor DarkCyan
