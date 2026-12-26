# Unattended daily runner for Agent Control Center research (Scout) using agy.exe
# Pure ASCII script so Windows PowerShell 5.1 never fails even if UTF-8 BOM is stripped.
# Do NOT register in Windows Task Scheduler until manual validation passes.

param(
    [switch]$DryRun,
    [switch]$Force
)

$ErrorActionPreference = "Stop"
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$RepoRoot = Split-Path -Parent $ScriptDir
$LogsDir = Join-Path $ScriptDir "logs"
$StateFile = Join-Path $LogsDir "last-run.txt"
$LockFile = Join-Path $LogsDir "running.lock"
$PromptFile = Join-Path $ScriptDir "acc-research-prompt.txt"
$DocsDir = Join-Path $RepoRoot "docs"
$ResearchDir = Join-Path $DocsDir "research"
$ScoutLogFile = Join-Path $DocsDir "scout-log.md"
$Today = (Get-Date).ToString("yyyy-MM-dd")

$Timestamp = (Get-Date).ToString("yyyy-MM-dd_HH-mm-ss")
$LogFile = Join-Path $LogsDir "$Timestamp.log"
$EventsLogFile = Join-Path $LogsDir "$Timestamp.ndjson"
$CliLogFile = Join-Path $LogsDir "${Timestamp}_cli.log"

function Resolve-AgyExe {
    $cmd = Get-Command "agy.exe" -ErrorAction SilentlyContinue
    if ($cmd -and $cmd.Source -and (Test-Path $cmd.Source)) {
        return $cmd.Source
    }
    if ($env:LOCALAPPDATA) {
        $fallback = Join-Path $env:LOCALAPPDATA "agy\bin\agy.exe"
        if (Test-Path $fallback) {
            return $fallback
        }
    }
    return $null
}

function Write-Log {
    param([string]$Message)
    $line = "[$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')] $Message"
    Add-Content -Path $LogFile -Value $line -Encoding UTF8
}

function Get-RepoSnapshot {
    param([string]$RootDir)
    $snapshot = @{}
    if (-not (Test-Path $RootDir)) {
        return $snapshot
    }
    $excludedDirs = @(
        (Join-Path $RootDir ".git"),
        (Join-Path $RootDir "target"),
        (Join-Path $RootDir "node_modules"),
        (Join-Path $RootDir "scripts\logs"),
        (Join-Path $RootDir "docs\.obsidian")
    )
    Get-ChildItem -Path $RootDir -Recurse -File -Force -ErrorAction SilentlyContinue | ForEach-Object {
        $fullPath = $_.FullName
        $skip = $false
        foreach ($ex in $excludedDirs) {
            if ($fullPath.StartsWith($ex + "\", [System.StringComparison]::OrdinalIgnoreCase) -or $fullPath.Equals($ex, [System.StringComparison]::OrdinalIgnoreCase)) {
                $skip = $true
                break
            }
        }
        if (-not $skip) {
            $snapshot[$fullPath] = $_.LastWriteTimeUtc.Ticks
        }
    }
    return $snapshot
}

$AgyExe = Resolve-AgyExe

if ($DryRun) {
    $promptLen = 0
    if (Test-Path $PromptFile) {
        $promptLen = ([System.IO.File]::ReadAllText($PromptFile, [System.Text.Encoding]::UTF8)).Length
    }
    Write-Output "RepoRoot=$RepoRoot"
    Write-Output "PromptFile=$PromptFile (Exists=$(Test-Path $PromptFile), Length=$promptLen)"
    Write-Output "ScoutLogFile=$ScoutLogFile (Exists=$(Test-Path $ScoutLogFile))"
    Write-Output "ResearchDir=$ResearchDir (Exists=$(Test-Path $ResearchDir))"
    Write-Output "AgyExe=$AgyExe (Exists=$([bool]$AgyExe))"
    if ((Test-Path $PromptFile) -and (Test-Path $ScoutLogFile) -and (Test-Path $ResearchDir)) {
        Write-Output "DRY-RUN OK"
        exit 0
    }
    Write-Error "DRY-RUN FAILED: missing required file or directory."
    exit 1
}

New-Item -ItemType Directory -Path $LogsDir -Force | Out-Null

# Prevent duplicate runs on the same day unless -Force is passed
if ((-not $Force) -and (Test-Path $StateFile)) {
    $lastRun = (Get-Content -Path $StateFile -Raw -Encoding UTF8).Trim()
    if ($lastRun -eq $Today) {
        exit 0
    }
}

# Prevent overlapping runs (ignore stale locks whose PID is no longer running)
if (Test-Path $LockFile) {
    $lockAge = (Get-Date) - (Get-Item $LockFile).LastWriteTime
    $lockPidRaw = (Get-Content -Path $LockFile -Raw -Encoding UTF8 -ErrorAction SilentlyContinue)
    $lockPid = 0
    $isPidAlive = $false
    if ($lockPidRaw -and [int]::TryParse($lockPidRaw.Trim(), [ref]$lockPid) -and $lockPid -gt 0) {
        $isPidAlive = [bool](Get-Process -Id $lockPid -ErrorAction SilentlyContinue)
    }
    if ($isPidAlive -and ($lockAge.TotalMinutes -lt 45)) {
        Write-Log "Another run appears active (PID: $lockPid, lock age: $([int]$lockAge.TotalMinutes) min). Exiting."
        exit 0
    }
    Write-Log "Removing stale running.lock (PID: $lockPid, alive: $isPidAlive, age: $([int]$lockAge.TotalMinutes) min)."
    Remove-Item -Path $LockFile -Force -ErrorAction SilentlyContinue
}

Set-Content -Path $LockFile -Value $PID -Encoding UTF8

try {
    if (-not $AgyExe) {
        Write-Log "ERROR: agy.exe not found in PATH or LOCALAPPDATA."
        exit 1
    }

    if (-not (Test-Path $PromptFile)) {
        Write-Log "ERROR: acc-research-prompt.txt not found at $PromptFile"
        exit 1
    }

    if (-not (Test-Path $ResearchDir)) {
        New-Item -ItemType Directory -Path $ResearchDir -Force | Out-Null
    }

    $Prompt = [System.IO.File]::ReadAllText($PromptFile, [System.Text.Encoding]::UTF8)
    $beforeSnapshot = Get-RepoSnapshot -RootDir $RepoRoot

    Write-Log "Starting daily Agent Control Center Scout research via agy.exe..."
    Write-Log "RepoRoot: $RepoRoot"
    Write-Log "Events log (stream-json): $EventsLogFile"
    Write-Log "CLI log: $CliLogFile"

    Push-Location $RepoRoot
    try {
        $output = & $AgyExe `
            --add-dir $RepoRoot `
            --no-server `
            --print-timeout 25m `
            --output-format stream-json `
            --log-file $CliLogFile `
            --dangerously-skip-permissions `
            -p $Prompt 2>&1
        $exitCode = $LASTEXITCODE
    }
    finally {
        Pop-Location
    }

    $output | Out-String | Set-Content -Path $EventsLogFile -Encoding UTF8
    Write-Log "agy.exe exited with code: $exitCode"

    # Post-run audit: only docs/scout-log.md and docs/research/*.md may be created or modified
    $afterSnapshot = Get-RepoSnapshot -RootDir $RepoRoot
    $researchPrefix = $ResearchDir.TrimEnd("\") + "\"
    $violations = @()
    foreach ($filePath in $afterSnapshot.Keys) {
        $isNew = -not $beforeSnapshot.ContainsKey($filePath)
        $isModified = $beforeSnapshot.ContainsKey($filePath) -and ($beforeSnapshot[$filePath] -ne $afterSnapshot[$filePath])
        if ($isNew -or $isModified) {
            $ext = [System.IO.Path]::GetExtension($filePath).ToLowerInvariant()
            $isScoutLog = $filePath.Equals($ScoutLogFile, [System.StringComparison]::OrdinalIgnoreCase)
            $isResearchMd = $filePath.StartsWith($researchPrefix, [System.StringComparison]::OrdinalIgnoreCase) -and ($ext -eq ".md")
            if (-not ($isScoutLog -or $isResearchMd)) {
                $violations += $filePath
            }
        }
    }

    # Also detect deleted files outside allowed scope
    foreach ($filePath in $beforeSnapshot.Keys) {
        if (-not $afterSnapshot.ContainsKey($filePath)) {
            $violations += "DELETED: $filePath"
        }
    }

    if ($violations.Count -gt 0) {
        Write-Log "SECURITY ALERT: Unauthorized file changes detected outside docs/research/*.md and docs/scout-log.md:"
        foreach ($v in $violations) {
            Write-Log "  - $v"
        }
        exit 2
    }

    Write-Log "Post-run audit OK: only docs/research/*.md and/or docs/scout-log.md touched."

    if ($exitCode -eq 0) {
        Set-Content -Path $StateFile -Value $Today -Encoding UTF8
        Write-Log "State updated: last successful run = $Today"
    }

    exit $exitCode
}
catch {
    Write-Log "EXCEPTION: $($_.Exception.Message)"
    exit 1
}
finally {
    if (Test-Path $LockFile) {
        Remove-Item -Path $LockFile -Force -ErrorAction SilentlyContinue
    }
}
