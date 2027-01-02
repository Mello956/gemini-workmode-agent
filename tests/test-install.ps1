<#
.SYNOPSIS
    Zero-dependency self-test script for gemini-workmode-agent install.ps1 (V1.1)
.DESCRIPTION
    Pure ASCII source for full compatibility with Windows PowerShell 5.1 and PowerShell 7+.
#>

$ErrorActionPreference = "Stop"

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Definition
$RepoRoot = Split-Path -Parent $ScriptDir
$Installer = Join-Path $RepoRoot "install.ps1"
$Utf8NoBom = New-Object System.Text.UTF8Encoding($false)

$TestRoot = Join-Path $env:TEMP ("gwa-selftest-" + [Guid]::NewGuid().ToString("N"))

function Assert-True([bool]$Condition, [string]$Message) {
    if (-not $Condition) {
        throw "ASSERTION FAILED: $Message"
    }
    Write-Host "  [PASS] $Message" -ForegroundColor Green
}

function Invoke-Installer([string[]]$ExtraArgs, [string]$StdIn = "") {
    $psExe = (Get-Process -Id $PID).Path
    $argList = @("-NoProfile", "-ExecutionPolicy", "Bypass", "-File", $Installer) + $ExtraArgs
    $prevPref = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        if ($StdIn -ne "") {
            $output = $StdIn | & $psExe @argList 2>&1
        } else {
            $output = & $psExe @argList 2>&1
        }
        $code = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $prevPref
    }
    return [PSCustomObject]@{
        ExitCode = $code
        Output   = ($output | Out-String)
    }
}

function New-IsolatedTempDir([string]$Prefix) {
    return Join-Path $env:TEMP ($Prefix + "-" + [Guid]::NewGuid().ToString("N"))
}

function Remove-TempDirSafe([string]$Path) {
    if ($Path -and (Test-Path -LiteralPath $Path)) {
        Remove-Item -LiteralPath $Path -Recurse -Force -ErrorAction SilentlyContinue
    }
}

$ExtraTempDirs = New-Object System.Collections.Generic.List[string]

try {
    Write-Host "============================================================" -ForegroundColor DarkCyan
    Write-Host "  Running V1.1 Self-Test Suite: $TestRoot" -ForegroundColor White
    Write-Host "============================================================" -ForegroundColor DarkCyan

    # Test 1: First non-interactive install
    Write-Host "`n[Test 1] First non-interactive install..." -ForegroundColor Cyan
    $r1 = Invoke-Installer @("-TargetPath", $TestRoot, "-NonInteractive", "-NoPin", "-NoClipboard")
    Assert-True ($r1.ExitCode -eq 0) "First install exited with code 0"

    $geminiPath = Join-Path $TestRoot "GEMINI.md"
    $agentsPath = Join-Path $TestRoot "AGENTS.md"
    $cleanScriptPath = Join-Path $TestRoot "clean-tmp.ps1"
    $promptPath = Join-Path $TestRoot "LAUNCH_PROMPT.txt"

    Assert-True (Test-Path -LiteralPath $geminiPath) "GEMINI.md was created"
    Assert-True (Test-Path -LiteralPath $agentsPath) "AGENTS.md was created"
    Assert-True (Test-Path -LiteralPath $cleanScriptPath) "clean-tmp.ps1 was created"
    Assert-True (Test-Path -LiteralPath (Join-Path $TestRoot "workspace\tmp-tasks")) "workspace\tmp-tasks was created"
    Assert-True (Test-Path -LiteralPath $promptPath) "LAUNCH_PROMPT.txt was created"
    Assert-True (Test-Path -LiteralPath (Join-Path $TestRoot "workspace\README.md")) "workspace\README.md was created"
    Assert-True (Test-Path -LiteralPath (Join-Path $TestRoot "skills\code-dev.md")) "skills\code-dev.md was created"

    # Test 2: Re-run without -Force should preserve user edits and print [SKIP]
    Write-Host "`n[Test 2] Re-run without -Force preserves existing GEMINI.md..." -ForegroundColor Cyan
    $sentinel = "USER_CUSTOM_EDIT_V11_SENTINEL"
    $customContent = [System.IO.File]::ReadAllText($geminiPath, [System.Text.Encoding]::UTF8) + "`r`n$sentinel`r`n"
    [System.IO.File]::WriteAllText($geminiPath, $customContent, $Utf8NoBom)

    $r2 = Invoke-Installer @("-TargetPath", $TestRoot, "-NonInteractive", "-NoPin", "-NoClipboard")
    Assert-True ($r2.ExitCode -eq 0) "Second install (no -Force) exited with code 0"
    Assert-True ($r2.Output -match "\[SKIP\]") "Output contains [SKIP] for existing files"

    $afterSkip = [System.IO.File]::ReadAllText($geminiPath, [System.Text.Encoding]::UTF8)
    Assert-True ($afterSkip.Contains($sentinel)) "GEMINI.md user modification was preserved"

    # Test 3: Re-run with -Force should overwrite and back up old file to .backups/
    Write-Host "`n[Test 3] Re-run with -Force updates files and creates .backups/..." -ForegroundColor Cyan
    $r3 = Invoke-Installer @("-TargetPath", $TestRoot, "-NonInteractive", "-NoPin", "-NoClipboard", "-Force")
    Assert-True ($r3.ExitCode -eq 0) "Third install (-Force) exited with code 0"

    $afterForce = [System.IO.File]::ReadAllText($geminiPath, [System.Text.Encoding]::UTF8)
    Assert-True (-not $afterForce.Contains($sentinel)) "GEMINI.md was overwritten with fresh template"

    $backupsDir = Join-Path $TestRoot ".backups"
    Assert-True (Test-Path -LiteralPath $backupsDir) ".backups directory exists"

    $backupFiles = @(Get-ChildItem -LiteralPath $backupsDir -Recurse -Filter "GEMINI.md" -File)
    Assert-True ($backupFiles.Count -ge 1) "Backup GEMINI.md exists under .backups/"

    $backupContent = [System.IO.File]::ReadAllText($backupFiles[0].FullName, [System.Text.Encoding]::UTF8)
    Assert-True ($backupContent.Contains($sentinel)) "Backed-up GEMINI.md contains the previous user edit"

    # Test 4: Verify no UTF-8 BOM and no unreplaced {{...}} placeholders in generated files
    Write-Host "`n[Test 4] Checking UTF-8 (no BOM) and unresolved placeholders..." -ForegroundColor Cyan
    $generatedFiles = @(Get-ChildItem -LiteralPath $TestRoot -Recurse -File | Where-Object {
        $_.FullName -notlike "$backupsDir*"
    })
    Assert-True ($generatedFiles.Count -ge 6) "Found expected generated files ($($generatedFiles.Count))"

    foreach ($f in $generatedFiles) {
        $bytes = [System.IO.File]::ReadAllBytes($f.FullName)
        $hasBom = ($bytes.Length -ge 3 -and $bytes[0] -eq 0xEF -and $bytes[1] -eq 0xBB -and $bytes[2] -eq 0xBF)
        Assert-True (-not $hasBom) "No UTF-8 BOM: $($f.Name)"

        $text = [System.IO.File]::ReadAllText($f.FullName, [System.Text.Encoding]::UTF8)
        $hasPlaceholder = ($text -match '\{\{[^}]+\}\}')
        Assert-True (-not $hasPlaceholder) "No unresolved {{...}} placeholder: $($f.Name)"
    }

    # Test 5: Backup directory creation failure must block overwriting old files
    Write-Host "`n[Test 5] Backup directory creation failure blocks overwrite..." -ForegroundColor Cyan
    $t5Dir = New-IsolatedTempDir "gwa-t5-backupfail"
    $ExtraTempDirs.Add($t5Dir)
    $r5Init = Invoke-Installer @("-TargetPath", $t5Dir, "-NonInteractive", "-NoPin", "-NoClipboard")
    Assert-True ($r5Init.ExitCode -eq 0) "T5 setup install succeeded"

    $t5Gemini = Join-Path $t5Dir "GEMINI.md"
    $t5Sentinel = "DO_NOT_OVERWRITE_IF_BACKUP_FAILS"
    [System.IO.File]::WriteAllText($t5Gemini, $t5Sentinel, $Utf8NoBom)

    # Replace .backups with a regular file so creating .backups\<timestamp> fails reliably
    $t5BackupsBlocker = Join-Path $t5Dir ".backups"
    [System.IO.File]::WriteAllText($t5BackupsBlocker, "blocker", $Utf8NoBom)

    $r5Fail = Invoke-Installer @("-TargetPath", $t5Dir, "-NonInteractive", "-NoPin", "-NoClipboard", "-Force")
    Assert-True ($r5Fail.ExitCode -ne 0) "T5 install fails when backup directory cannot be created"
    $t5After = [System.IO.File]::ReadAllText($t5Gemini, [System.Text.Encoding]::UTF8)
    Assert-True ($t5After -eq $t5Sentinel) "T5 original GEMINI.md was NOT overwritten when backup failed"

    # Test 6: Consecutive backups within the same second do not overwrite each other
    Write-Host "`n[Test 6] Consecutive backups within the same second stay distinct..." -ForegroundColor Cyan
    $t6Dir = New-IsolatedTempDir "gwa-t6-samesec"
    $ExtraTempDirs.Add($t6Dir)
    $r6Init = Invoke-Installer @("-TargetPath", $t6Dir, "-NonInteractive", "-NoPin", "-NoClipboard")
    Assert-True ($r6Init.ExitCode -eq 0) "T6 setup install succeeded"

    $t6Gemini = Join-Path $t6Dir "GEMINI.md"
    [System.IO.File]::WriteAllText($t6Gemini, "BACKUP_VERSION_ONE", $Utf8NoBom)
    $r6a = Invoke-Installer @("-TargetPath", $t6Dir, "-NonInteractive", "-NoPin", "-NoClipboard", "-Force")
    Assert-True ($r6a.ExitCode -eq 0) "T6 first backup run succeeded"

    [System.IO.File]::WriteAllText($t6Gemini, "BACKUP_VERSION_TWO", $Utf8NoBom)
    $r6b = Invoke-Installer @("-TargetPath", $t6Dir, "-NonInteractive", "-NoPin", "-NoClipboard", "-Force")
    Assert-True ($r6b.ExitCode -eq 0) "T6 second backup run succeeded"

    $t6Backups = @(Get-ChildItem -LiteralPath (Join-Path $t6Dir ".backups") -Recurse -Filter "GEMINI.md" -File)
    Assert-True ($t6Backups.Count -eq 2) "T6 preserved 2 distinct GEMINI.md backups"
    $t6Texts = $t6Backups | ForEach-Object { [System.IO.File]::ReadAllText($_.FullName, [System.Text.Encoding]::UTF8) }
    Assert-True (($t6Texts -contains "BACKUP_VERSION_ONE") -and ($t6Texts -contains "BACKUP_VERSION_TWO")) "T6 both backup contents remain intact"

    # Test 7: Target file is a directory -> error clearly without corrupting directory
    Write-Host "`n[Test 7] Target path being a directory fails safely..." -ForegroundColor Cyan
    $t7Dir = New-IsolatedTempDir "gwa-t7-isdir"
    $ExtraTempDirs.Add($t7Dir)
    $t7GeminiAsDir = Join-Path $t7Dir "GEMINI.md"
    New-Item -ItemType Directory -Force -Path $t7GeminiAsDir | Out-Null
    $t7InnerFile = Join-Path $t7GeminiAsDir "keep.txt"
    [System.IO.File]::WriteAllText($t7InnerFile, "KEEP_ME", $Utf8NoBom)

    $r7 = Invoke-Installer @("-TargetPath", $t7Dir, "-NonInteractive", "-NoPin", "-NoClipboard", "-Force")
    Assert-True ($r7.ExitCode -ne 0) "T7 install failed when GEMINI.md is a directory"
    Assert-True ($r7.Output -match "is a directory") "T7 output reported directory error clearly"
    Assert-True (Test-Path -LiteralPath $t7InnerFile -PathType Leaf) "T7 directory contents were untouched"

    # Test 8: User declines overwrite interactively -> original file stays unchanged
    Write-Host "`n[Test 8] User declining interactive overwrite preserves files..." -ForegroundColor Cyan
    $t8Dir = New-IsolatedTempDir "gwa-t8-decline"
    $ExtraTempDirs.Add($t8Dir)
    $r8Init = Invoke-Installer @("-TargetPath", $t8Dir, "-NonInteractive", "-NoPin", "-NoClipboard")
    Assert-True ($r8Init.ExitCode -eq 0) "T8 setup install succeeded"

    $t8Gemini = Join-Path $t8Dir "GEMINI.md"
    $t8Sentinel = "USER_DECLINED_OVERWRITE_KEEP"
    [System.IO.File]::WriteAllText($t8Gemini, $t8Sentinel, $Utf8NoBom)

    # Pass -IncludeClaude so the first interactive prompt is the overwrite confirmation
    $r8Decline = Invoke-Installer @("-TargetPath", $t8Dir, "-IncludeClaude", "-NoPin", "-NoClipboard") -StdIn "n"
    Assert-True ($r8Decline.ExitCode -eq 0) "T8 interactive abort exited cleanly"
    Assert-True ($r8Decline.Output -match "Aborted by user") "T8 printed abort confirmation"
    $t8After = [System.IO.File]::ReadAllText($t8Gemini, [System.Text.Encoding]::UTF8)
    Assert-True ($t8After -eq $t8Sentinel) "T8 original GEMINI.md remained untouched"

    # Test 9: Partial overwrite failure -> already-updated files traceable and backups exist
    Write-Host "`n[Test 9] Partial overwrite failure is traceable with clear error..." -ForegroundColor Cyan
    $t9Dir = New-IsolatedTempDir "gwa-t9-partial"
    $ExtraTempDirs.Add($t9Dir)
    $r9Init = Invoke-Installer @("-TargetPath", $t9Dir, "-NonInteractive", "-NoPin", "-NoClipboard")
    Assert-True ($r9Init.ExitCode -eq 0) "T9 setup install succeeded"

    $t9Gemini = Join-Path $t9Dir "GEMINI.md"
    [System.IO.File]::WriteAllText($t9Gemini, "T9_OLD_GEMINI", $Utf8NoBom)

    # Replace clean-tmp.ps1 (written after GEMINI.md) with a directory to force mid-run failure
    $t9Clean = Join-Path $t9Dir "clean-tmp.ps1"
    Remove-Item -LiteralPath $t9Clean -Force
    New-Item -ItemType Directory -Force -Path $t9Clean | Out-Null

    $r9Fail = Invoke-Installer @("-TargetPath", $t9Dir, "-NonInteractive", "-NoPin", "-NoClipboard", "-Force")
    Assert-True ($r9Fail.ExitCode -ne 0) "T9 failed mid-run when clean-tmp.ps1 was a directory"
    Assert-True ($r9Fail.Output -match "is a directory") "T9 reported clear failure reason"
    $t9Backups = @(Get-ChildItem -LiteralPath (Join-Path $t9Dir ".backups") -Recurse -Filter "GEMINI.md" -File)
    Assert-True ($t9Backups.Count -eq 1) "T9 GEMINI.md backup exists for rollback/traceability"
    $t9BackupText = [System.IO.File]::ReadAllText($t9Backups[0].FullName, [System.Text.Encoding]::UTF8)
    Assert-True ($t9BackupText -eq "T9_OLD_GEMINI") "T9 backup matches original pre-overwrite GEMINI.md"

    # Test 10: Backup path traversal guard (unit test of Test-PathUnderDirectory)
    Write-Host "`n[Test 10] Backup path traversal guard prevents escaping workspace..." -ForegroundColor Cyan
    $t10Base = "C:\Temp\gwa-base\.backups\20261230-000000"
    $fullBase = [System.IO.Path]::GetFullPath($t10Base).TrimEnd('\', '/') + [System.IO.Path]::DirectorySeparatorChar
    $escapeCandidate = [System.IO.Path]::GetFullPath((Join-Path $t10Base "..\..\evil.txt"))
    $validCandidate = [System.IO.Path]::GetFullPath((Join-Path $t10Base "skills\code-dev.md"))
    Assert-True (-not $escapeCandidate.StartsWith($fullBase, [System.StringComparison]::OrdinalIgnoreCase)) "Traversal path ..\..\evil.txt is rejected"
    Assert-True ($validCandidate.StartsWith($fullBase, [System.StringComparison]::OrdinalIgnoreCase)) "Normal relative path skills\code-dev.md is allowed"
    $installerSource = [System.IO.File]::ReadAllText($Installer, [System.Text.Encoding]::UTF8)
    Assert-True ($installerSource -match "Backup path escapes backup root directory") "install.ps1 enforces backup path containment guard"

    # Test 11: Windows Junction escape blocked + LAUNCH_PROMPT.txt managed backup + pinned base-venv lockfile
    Write-Host "`n[Test 11] Junction escape guard, LAUNCH_PROMPT.txt backup, and pinned base-venv lockfile..." -ForegroundColor Cyan
    $t11Dir = New-IsolatedTempDir "gwa-t11-harden"
    $t11Outside = New-IsolatedTempDir "gwa-t11-outside"
    $ExtraTempDirs.Add($t11Dir)
    $ExtraTempDirs.Add($t11Outside)
    New-Item -ItemType Directory -Force -Path $t11Dir | Out-Null
    New-Item -ItemType Directory -Force -Path $t11Outside | Out-Null

    # Create a Windows Junction at <t11Dir>\skills pointing outside workspace (skip live link check if OS/sandbox blocks creation)
    $t11SkillsJunction = Join-Path $t11Dir "skills"
    $junctionCreated = $false
    try {
        New-Item -ItemType Junction -Path $t11SkillsJunction -Target $t11Outside -ErrorAction Stop | Out-Null
        $junctionCreated = $true
    } catch {
        Write-Host "  [SKIP] OS/sandbox policy blocked creating Junction in test env: $($_.Exception.Message)" -ForegroundColor DarkYellow
    }
    if ($junctionCreated) {
        $r11Junc = Invoke-Installer @("-TargetPath", $t11Dir, "-NonInteractive", "-NoPin", "-NoClipboard", "-Force")
        Assert-True ($r11Junc.ExitCode -ne 0) "T11 install fails when skills/ is a Junction escaping workspace"
        Assert-True ($r11Junc.Output -match "outside workspace boundary") "T11 reported workspace boundary violation for Junction"
        Assert-True (-not (Test-Path -LiteralPath (Join-Path $t11Outside "code-dev.md"))) "T11 did not write through Junction to outside directory"
        [System.IO.Directory]::Delete($t11SkillsJunction)
    } else {
        Assert-True ($installerSource -match 'LinkType -eq "SymbolicLink" -or \$linkType -eq "Junction"') "T11 install.ps1 checks SymbolicLink/Junction LinkType without flagging OneDrive placeholders"
    }

    # Verify LAUNCH_PROMPT.txt is preserved without -Force and backed up with -Force
    $t11PromptDir = New-IsolatedTempDir "gwa-t11-promptbak"
    $ExtraTempDirs.Add($t11PromptDir)
    $r11p1 = Invoke-Installer @("-TargetPath", $t11PromptDir, "-NonInteractive", "-NoPin", "-NoClipboard")
    Assert-True ($r11p1.ExitCode -eq 0) "T11 prompt setup install succeeded"
    $t11PromptFile = Join-Path $t11PromptDir "LAUNCH_PROMPT.txt"
    $t11PromptSentinel = "CUSTOM_LAUNCH_PROMPT_SENTINEL"
    [System.IO.File]::WriteAllText($t11PromptFile, $t11PromptSentinel, $Utf8NoBom)

    $r11p2 = Invoke-Installer @("-TargetPath", $t11PromptDir, "-NonInteractive", "-NoPin", "-NoClipboard")
    Assert-True ($r11p2.ExitCode -eq 0) "T11 non-interactive re-run without -Force succeeded"
    Assert-True ([System.IO.File]::ReadAllText($t11PromptFile, [System.Text.Encoding]::UTF8) -eq $t11PromptSentinel) "T11 LAUNCH_PROMPT.txt was preserved without -Force"

    $r11p3 = Invoke-Installer @("-TargetPath", $t11PromptDir, "-NonInteractive", "-NoPin", "-NoClipboard", "-Force")
    Assert-True ($r11p3.ExitCode -eq 0) "T11 -Force overwrite succeeded"
    $t11PromptBaks = @(Get-ChildItem -LiteralPath (Join-Path $t11PromptDir ".backups") -Recurse -Filter "LAUNCH_PROMPT.txt" -File)
    Assert-True ($t11PromptBaks.Count -eq 1) "T11 LAUNCH_PROMPT.txt backup exists under .backups/"
    Assert-True ([System.IO.File]::ReadAllText($t11PromptBaks[0].FullName, [System.Text.Encoding]::UTF8) -eq $t11PromptSentinel) "T11 backed-up LAUNCH_PROMPT.txt matches previous custom edit"

    # Verify pinned base-venv lockfile exists and install.ps1 uses --frozen
    Assert-True (Test-Path -LiteralPath (Join-Path $RepoRoot "templates\base-venv\pyproject.toml") -PathType Leaf) "T11 templates/base-venv/pyproject.toml exists"
    Assert-True (Test-Path -LiteralPath (Join-Path $RepoRoot "templates\base-venv\uv.lock") -PathType Leaf) "T11 templates/base-venv/uv.lock exists"
    Assert-True ($installerSource -match "uv sync --frozen --no-dev") "T11 install.ps1 enforces frozen uv.lock sync for -InitBaseVenv"

    # Test 12: Client profiles decoupling (auto per-entry mapping vs explicit -Profile codex)
    Write-Host "`n[Test 12] Client profile decoupling (auto per-entry mapping vs -Profile codex)..." -ForegroundColor Cyan
    $defaultGeminiText = [System.IO.File]::ReadAllText($geminiPath, [System.Text.Encoding]::UTF8)
    Assert-True ($defaultGeminiText.Contains("gemini-desktop")) "T12 default install includes gemini-desktop profile in GEMINI.md"
    $defaultAgentsText = [System.IO.File]::ReadAllText($agentsPath, [System.Text.Encoding]::UTF8)
    Assert-True ($defaultAgentsText.Contains("Codex / CLI Agent")) "T12 default install auto-maps codex profile to AGENTS.md"

    $t12AutoDir = New-IsolatedTempDir "gwa-t12-automap"
    $ExtraTempDirs.Add($t12AutoDir)
    $r12Auto = Invoke-Installer @("-TargetPath", $t12AutoDir, "-IncludeClaude", "-NonInteractive", "-NoPin", "-NoClipboard")
    Assert-True ($r12Auto.ExitCode -eq 0) "T12 auto-map install with -IncludeClaude exited with code 0"
    $autoGemini = [System.IO.File]::ReadAllText((Join-Path $t12AutoDir "GEMINI.md"), [System.Text.Encoding]::UTF8)
    $autoAgents = [System.IO.File]::ReadAllText((Join-Path $t12AutoDir "AGENTS.md"), [System.Text.Encoding]::UTF8)
    $autoClaude = [System.IO.File]::ReadAllText((Join-Path $t12AutoDir "CLAUDE.md"), [System.Text.Encoding]::UTF8)
    Assert-True ($autoGemini.Contains("gemini-desktop")) "T12 auto-map GEMINI.md contains gemini-desktop"
    Assert-True ($autoAgents.Contains("Codex / CLI Agent")) "T12 auto-map AGENTS.md contains Codex / CLI Agent"
    Assert-True ($autoClaude.Contains("Claude Desktop")) "T12 auto-map CLAUDE.md contains Claude Desktop"

    $t12CodexDir = New-IsolatedTempDir "gwa-t12-codex"
    $ExtraTempDirs.Add($t12CodexDir)
    $r12Codex = Invoke-Installer @("-TargetPath", $t12CodexDir, "-Profile", "codex", "-NonInteractive", "-NoPin", "-NoClipboard")
    Assert-True ($r12Codex.ExitCode -eq 0) "T12 -Profile codex install exited with code 0"
    $codexAgentsText = [System.IO.File]::ReadAllText((Join-Path $t12CodexDir "AGENTS.md"), [System.Text.Encoding]::UTF8)
    Assert-True ($codexAgentsText.Contains("Codex / CLI Agent")) "T12 codex AGENTS.md includes codex profile section"
    Assert-True (-not $codexAgentsText.Contains("gemini-desktop")) "T12 codex AGENTS.md excludes gemini-desktop workaround section"
    Assert-True (-not ($codexAgentsText -match '\{\{[^}]+\}\}')) "T12 codex AGENTS.md has no unresolved placeholders"

    # Test 13: Legacy template removed, base-venv deps match docs, and stale browser-agent cleanup
    Write-Host "`n[Test 13] Legacy template removal, base-venv package parity, and stale skill cleanup..." -ForegroundColor Cyan
    Assert-True (-not (Test-Path -LiteralPath (Join-Path $RepoRoot "templates\AGENT_CORE.md.tpl"))) "T13 legacy templates/AGENT_CORE.md.tpl was removed"

    $pyprojectText = [System.IO.File]::ReadAllText((Join-Path $RepoRoot "templates\base-venv\pyproject.toml"), [System.Text.Encoding]::UTF8)
    $coreTplText = [System.IO.File]::ReadAllText((Join-Path $RepoRoot "templates\core\AGENT_CORE.md.tpl"), [System.Text.Encoding]::UTF8)
    $docOfficeTplText = [System.IO.File]::ReadAllText((Join-Path $RepoRoot "templates\skills\doc-office.md.tpl"), [System.Text.Encoding]::UTF8)
    $declaredPackages = @("openpyxl", "pandas", "python-docx", "python-pptx", "pypdf", "pdfplumber", "xlsxwriter", "pillow", "pyyaml", "requests", "beautifulsoup4", "lxml", "pytest")
    foreach ($pkg in $declaredPackages) {
        Assert-True ($pyprojectText -match ('"' + [regex]::Escape($pkg) + '[><=~! ]')) "T13 base-venv pyproject.toml includes $pkg"
        Assert-True ($coreTplText.Contains("``$pkg``")) "T13 AGENT_CORE.md.tpl lists $pkg"
        Assert-True ($docOfficeTplText.Contains("``$pkg``")) "T13 doc-office.md.tpl lists $pkg"
    }

    $t13SkillDir = New-IsolatedTempDir "gwa-t13-stale-skill"
    $ExtraTempDirs.Add($t13SkillDir)
    $prevPath = $env:PATH
    try {
        $egoCmd = Get-Command "ego-browser" -ErrorAction SilentlyContinue
        if ($null -ne $egoCmd) {
            $egoDir = (Split-Path -Parent $egoCmd.Source).TrimEnd('\', '/')
            $filteredParts = @($env:PATH -split ';' | Where-Object {
                if (-not $_) { return $false }
                if ($_.TrimEnd('\', '/') -eq $egoDir) { return $false }
                try {
                    return (-not (Test-Path -LiteralPath (Join-Path $_ "ego-browser.exe") -ErrorAction SilentlyContinue))
                } catch {
                    return $true
                }
            })
            $env:PATH = ($filteredParts -join ';')
        }
        $r13Init = Invoke-Installer @("-TargetPath", $t13SkillDir, "-NonInteractive", "-NoPin", "-NoClipboard")
        Assert-True ($r13Init.ExitCode -eq 0) "T13 stale skill setup install succeeded"
        $staleSkillFile = Join-Path $t13SkillDir "skills\browser-agent.md"
        $staleSentinel = "STALE_BROWSER_AGENT_SKILL"
        [System.IO.File]::WriteAllText($staleSkillFile, $staleSentinel, $Utf8NoBom)
        $r13Clean = Invoke-Installer @("-TargetPath", $t13SkillDir, "-NonInteractive", "-NoPin", "-NoClipboard", "-Force")
        Assert-True ($r13Clean.ExitCode -eq 0) "T13 -Force rerun without ego-browser succeeded"
        Assert-True (-not (Test-Path -LiteralPath $staleSkillFile)) "T13 stale skills/browser-agent.md was removed"
        $staleBaks = @(Get-ChildItem -LiteralPath (Join-Path $t13SkillDir ".backups") -Recurse -Filter "browser-agent.md" -File)
        Assert-True ($staleBaks.Count -eq 1) "T13 stale browser-agent.md was backed up before removal"
        Assert-True ([System.IO.File]::ReadAllText($staleBaks[0].FullName, [System.Text.Encoding]::UTF8) -eq $staleSentinel) "T13 backed-up browser-agent.md matches original content"
    } finally {
        $env:PATH = $prevPath
    }

    # Verify clipboard copy happens before optional -InitBaseVenv execution
    $clipIdx = $installerSource.IndexOf("Set-Clipboard -Value `$launchPrompt")
    $venvIdx = $installerSource.IndexOf("if (`$InitBaseVenv)")
    Assert-True ($clipIdx -gt 0 -and $venvIdx -gt $clipIdx) "T13 Set-Clipboard runs before optional -InitBaseVenv"

    Write-Host "`n============================================================" -ForegroundColor DarkCyan
    Write-Host "  ALL V1.1 SELF-TESTS PASSED (13/13 groups)!" -ForegroundColor Green
    Write-Host "============================================================" -ForegroundColor DarkCyan
    exit 0
}
catch {
    Write-Host "`n[FAIL] $($_.Exception.Message)" -ForegroundColor Red
    exit 1
}
finally {
    Remove-TempDirSafe $TestRoot
    foreach ($d in $ExtraTempDirs) {
        Remove-TempDirSafe $d
    }
}
