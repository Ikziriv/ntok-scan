<#
.SYNOPSIS
    Keep the ntok-scan workspace small by cleaning Cargo build artifacts.

.DESCRIPTION
    Supports multiple cleanup modes so you can reclaim disk space without
    unnecessarily wiping cached third-party dependencies.

.PARAMETER Mode
    smart     (Default) Clean docs, release artifacts (if -IncludeRelease),
              and stale deps via `cargo-sweep` if installed (or workspace
              artifacts if `cargo-sweep` is not installed).
    workspace Clean only this workspace's crates (`cargo clean --workspace`),
              keeping compiled third-party dependencies cached.
    release   Clean release and doc artifacts (`cargo clean --release --doc`).
    full      Wipe the entire `target/` directory (`cargo clean`).

.PARAMETER Days
    Age threshold in days for `cargo-sweep` in `smart` mode (default: 7).

.PARAMETER IncludeRelease
    In `smart` mode, also remove `target/release` artifacts.

.PARAMETER IncludeReports
    Also remove generated scan outputs in `reports/` (off by default).

.PARAMETER DryRun
    Show what would be cleaned without deleting any files.

.EXAMPLE
    .\scripts\clean.ps1
    .\scripts\clean.ps1 -Mode workspace
    .\scripts\clean.ps1 -Mode full -DryRun
    .\scripts\clean.ps1 -Mode smart -IncludeRelease -Days 3
#>
[CmdletBinding()]
param(
    [ValidateSet("smart", "workspace", "release", "full")]
    [string]$Mode = "smart",

    [ValidateRange(1, 365)]
    [int]$Days = 7,

    [switch]$IncludeRelease,
    [switch]$IncludeReports,
    [switch]$DryRun
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$RepoRoot = Split-Path -Parent $PSScriptRoot
Push-Location $RepoRoot

function Get-DirSizeMB {
    param([string]$Path)
    if (-not (Test-Path -LiteralPath $Path)) {
        return 0.0
    }
    $sum = (Get-ChildItem -LiteralPath $Path -Recurse -File -Force -ErrorAction SilentlyContinue |
        Measure-Object -Property Length -Sum).Sum
    if ($null -eq $sum) { return 0.0 }
    return [math]::Round($sum / 1MB, 2)
}

function Invoke-CargoClean {
    param([string[]]$CleanArgs)
    $allArgs = @("clean") + $CleanArgs
    if ($DryRun) {
        $allArgs += "--dry-run"
    }
    Write-Host "-> cargo $($allArgs -join ' ')" -ForegroundColor Cyan
    & cargo @allArgs
    if ($LASTEXITCODE -ne 0) {
        throw "cargo $($allArgs -join ' ') failed with exit code $LASTEXITCODE"
    }
}

try {
    $targetDir = Join-Path $RepoRoot "target"
    $reportsDir = Join-Path $RepoRoot "reports"

    $beforeTargetMB = Get-DirSizeMB -Path $targetDir
    $beforeReportsMB = if ($IncludeReports) { Get-DirSizeMB -Path $reportsDir } else { 0.0 }

    Write-Host "ntok-scan cleanup (mode: $Mode$(if ($DryRun) { ', dry-run' }))" -ForegroundColor Green
    Write-Host "Current target/ size: $beforeTargetMB MB"

    switch ($Mode) {
        "full" {
            Invoke-CargoClean -CleanArgs @()
        }
        "workspace" {
            Invoke-CargoClean -CleanArgs @("--workspace")
            Invoke-CargoClean -CleanArgs @("--doc")
        }
        "release" {
            Invoke-CargoClean -CleanArgs @("--release")
            Invoke-CargoClean -CleanArgs @("--doc")
        }
        "smart" {
            Invoke-CargoClean -CleanArgs @("--doc")
            if ($IncludeRelease) {
                Invoke-CargoClean -CleanArgs @("--release")
            }

            $hasSweep = $null -ne (Get-Command cargo-sweep -ErrorAction SilentlyContinue)
            if ($hasSweep) {
                $sweepArgs = @("sweep", "-t", "$Days")
                if ($DryRun) {
                    $sweepArgs += "-d"
                }
                Write-Host "-> cargo $($sweepArgs -join ' ')" -ForegroundColor Cyan
                & cargo @sweepArgs
                if ($LASTEXITCODE -ne 0) {
                    throw "cargo sweep failed with exit code $LASTEXITCODE"
                }
            }
            else {
                Write-Host "Note: 'cargo-sweep' not found; falling back to cleaning workspace crates only." -ForegroundColor Yellow
                Write-Host "      Install it for age-based dependency pruning: cargo install cargo-sweep" -ForegroundColor DarkGray
                Invoke-CargoClean -CleanArgs @("--workspace")
            }
        }
    }

    if ($IncludeReports -and (Test-Path -LiteralPath $reportsDir)) {
        if ($DryRun) {
            Write-Host "-> [dry-run] Would clean $reportsDir ($beforeReportsMB MB)" -ForegroundColor Cyan
        }
        else {
            Write-Host "-> Cleaning $reportsDir" -ForegroundColor Cyan
            Get-ChildItem -LiteralPath $reportsDir -Force | Remove-Item -Recurse -Force
        }
    }

    if (-not $DryRun) {
        $afterTargetMB = Get-DirSizeMB -Path $targetDir
        $savedMB = [math]::Round(($beforeTargetMB - $afterTargetMB), 2)
        Write-Host "Done. target/ is now $afterTargetMB MB (reclaimed $savedMB MB)." -ForegroundColor Green
    }
    else {
        Write-Host "Dry-run complete. No files were deleted." -ForegroundColor Yellow
    }
}
finally {
    Pop-Location
}
