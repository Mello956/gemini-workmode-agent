<#
.SYNOPSIS
    Inspect recent JSONL audit log entries for gemini-workmode-agent V2.0 Remote MCP.
.DESCRIPTION
    Pure ASCII source for full Windows PowerShell 5.1 and PowerShell 7+ compatibility.
#>

[CmdletBinding()]
param(
    [string]$AuditLogPath = "",
    [int]$Tail = 30,
    [switch]$BlockedOnly,
    [switch]$AsJson
)

$ErrorActionPreference = "Stop"
if ([string]::IsNullOrWhiteSpace($AuditLogPath)) {
    $AuditLogPath = Join-Path $env:LOCALAPPDATA "gemini-workmode-remote\audit.jsonl"
}

if (-not (Test-Path -LiteralPath $AuditLogPath -PathType Leaf)) {
    Write-Host "[INFO] Audit log not found yet: $AuditLogPath" -ForegroundColor Yellow
    exit 0
}

$items = New-Object System.Collections.Generic.List[object]

if ($BlockedOnly) {
    $scanPaths = @()
    $rotated = "$AuditLogPath.1"
    if (Test-Path -LiteralPath $rotated -PathType Leaf) {
        $scanPaths += $rotated
    }
    $scanPaths += $AuditLogPath

    foreach ($p in $scanPaths) {
        foreach ($line in [System.IO.File]::ReadLines($p, [System.Text.Encoding]::UTF8)) {
            if ([string]::IsNullOrWhiteSpace($line)) { continue }
            try {
                $obj = $line | ConvertFrom-Json
                if ($obj.status -eq "denied" -or $obj.event_type -eq "security_block") {
                    $items.Add($obj)
                }
            } catch {
                continue
            }
        }
    }
} else {
    $lines = Get-Content -LiteralPath $AuditLogPath -Encoding UTF8 -Tail ($Tail * 4)
    foreach ($line in $lines) {
        if ([string]::IsNullOrWhiteSpace($line)) { continue }
        try {
            $obj = $line | ConvertFrom-Json
            $items.Add($obj)
        } catch {
            continue
        }
    }
}

$slice = if ($items.Count -gt $Tail) {
    $items.GetRange($items.Count - $Tail, $Tail)
} else {
    $items
}

if ($slice.Count -eq 0) {
    Write-Host "[INFO] No matching audit records found." -ForegroundColor Gray
    exit 0
}

if ($AsJson) {
    $slice | ConvertTo-Json -Depth 6
    exit 0
}

Write-Host "=== Remote MCP Audit Log ($AuditLogPath) ===" -ForegroundColor Cyan
foreach ($e in $slice) {
    $color = switch ($e.status) {
        "denied" { "Red" }
        "error"  { "Yellow" }
        default  { "Gray" }
    }
    $detailStr = if ($e.detail) { ($e.detail | ConvertTo-Json -Compress) } else { "" }
    Write-Host ("[{0}] {1,-14} {2,-18} {3,-7} {4} {5}" -f $e.ts, $e.event_type, $e.action, $e.status, $e.target, $detailStr) -ForegroundColor $color
}
