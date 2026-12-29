# One-click cleanup for temporary browser scripts and scraped caches
# Pure ASCII source guarantees 100% compatibility with Windows PowerShell 5.1 & pwsh 7+
$target = "{{WORKSPACE_PATH}}\workspace\tmp-browser"
if (Test-Path -LiteralPath $target) {
    Get-ChildItem -LiteralPath $target -Force | Remove-Item -Recurse -Force
    Write-Host "[OK] Cleared all temporary files under: $target" -ForegroundColor Green
} else {
    New-Item -ItemType Directory -Force -Path $target | Out-Null
    Write-Host "[OK] Recreated clean directory: $target" -ForegroundColor Green
}
