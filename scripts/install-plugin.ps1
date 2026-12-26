param(
    [string]$TargetDir = (Join-Path $env:USERPROFILE ".gemini\config\plugins\agent-control-center")
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$SourceDir = Join-Path $RepoRoot "dist\plugin"

$RequiredFiles = @("plugin.json", "mcp_config.json", "agent-control-center.exe")
foreach ($file in $RequiredFiles) {
    $full = Join-Path $SourceDir $file
    if (-not (Test-Path $full)) {
        throw "Missing '$full'. Run scripts/build-plugin.ps1 first."
    }
}

New-Item -ItemType Directory -Force -Path $TargetDir | Out-Null
foreach ($file in $RequiredFiles) {
    Copy-Item -Path (Join-Path $SourceDir $file) -Destination (Join-Path $TargetDir $file) -Force
}

$InstalledExe = Join-Path $TargetDir "agent-control-center.exe"
$InstalledMcpConfig = @{
    mcpServers = @{
        "agent-control-center" = @{
            command = $InstalledExe
            args = @("--mode", "mcp")
        }
    }
} | ConvertTo-Json -Depth 4

[System.IO.File]::WriteAllText(
    (Join-Path $TargetDir "mcp_config.json"),
    $InstalledMcpConfig,
    (New-Object System.Text.UTF8Encoding $false)
)

Write-Host "Agent Control Center plugin installed at: $TargetDir"
Write-Host "Restart Antigravity or reload plugins to activate."
