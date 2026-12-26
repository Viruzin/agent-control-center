Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$UiDir = Join-Path $RepoRoot "ui"
$DistPlugin = Join-Path $RepoRoot "dist\plugin"
$ReleaseBin = Join-Path $RepoRoot "target\release\agent-control-center.exe"

Write-Host "[1/3] Building self-contained UI bundle..."
pnpm --dir $UiDir install --frozen-lockfile
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
pnpm --dir $UiDir test
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
pnpm --dir $UiDir build
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host "[2/3] Building release binary (agent-control-center.exe)..."
Push-Location $RepoRoot
try {
    cargo build --release --locked -p agent-control-center
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
} finally {
    Pop-Location
}

if (-not (Test-Path $ReleaseBin)) {
    throw "Release binary not found at $ReleaseBin"
}

Write-Host "[3/3] Packaging dist\plugin\..."
New-Item -ItemType Directory -Force -Path $DistPlugin | Out-Null
Copy-Item -Path $ReleaseBin -Destination (Join-Path $DistPlugin "agent-control-center.exe") -Force

$PluginJson = @'
{
  "name": "agent-control-center",
  "displayName": "Agent Control Center",
  "version": "0.1.0",
  "description": "Panel de control visual y seguro (MCP App + daemon local en Rust) para observar y gestionar agentes y subagentes en tiempo real.",
  "mcpServers": "mcp_config.json",
  "suggestedPrompts": [
    "Abre Agent Control Center",
    "Lista los agentes activos y alertas pendientes"
  ]
}
'@

$McpConfigJson = @'
{
  "mcpServers": {
    "agent-control-center": {
      "command": "agent-control-center.exe",
      "args": ["--mode", "mcp"]
    }
  }
}
'@

[System.IO.File]::WriteAllText((Join-Path $DistPlugin "plugin.json"), $PluginJson, (New-Object System.Text.UTF8Encoding $false))
[System.IO.File]::WriteAllText((Join-Path $DistPlugin "mcp_config.json"), $McpConfigJson, (New-Object System.Text.UTF8Encoding $false))

Write-Host "Plugin packaged successfully at $DistPlugin"
